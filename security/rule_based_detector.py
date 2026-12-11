from abc import abstractmethod
from datetime import datetime, timezone
from pathlib import Path
import re
import time
from typing import Any
import yaml  # type: ignore[import-untyped]

from security.base_detector import BaseDetector, DetectorConfig
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.exceptions import (
    ConfigurationError,
    DetectorExecutionError,
    RuleLoadingError,
)
from security.models import DetectionResult
from security.text_views import (
    SUPPORTED_VIEWS,
    VALIDATORS,
    VIEW_NORMALIZED,
    build_view,
    view_baseline,
)

_DEFAULT_VIEWS: tuple[str, ...] = (VIEW_NORMALIZED,)
_ALL_MATCH_SOURCES: tuple[str, ...] = ("regex", "keywords", "phrases")
_VIEWS_SKIPPED = "__views_skipped__"
_DEADLINE = "__deadline__"


class RuleBasedDetector(BaseDetector):
    """
    Generic base class for all YAML rule-based security detectors.
    """

    @property
    @abstractmethod
    def default_threat_type(self) -> ThreatType:
        """
        The fallback threat type returned when a rule doesn't specify one or errors.
        """
        pass

    @property
    @abstractmethod
    def default_severity(self) -> SeverityLevel:
        """
        The fallback severity returned when a rule doesn't specify one or errors.
        """
        pass

    def __init__(
        self, default_rule_name: str, config: DetectorConfig | None = None
    ) -> None:
        """
        Initializes the detector, locating and loading the rule configuration.
        """
        super().__init__(config)

        rule_path_str = (
            self.config.rule_file or f"security/rules/{default_rule_name}.yaml"
        )
        rule_path = Path(rule_path_str)
        if not rule_path.exists():
            rule_path = Path(__file__).parent / "rules" / f"{default_rule_name}.yaml"

        self._compiled_rules: list[dict[str, Any]] = self._load_and_compile_rules(
            rule_path
        )

    def detect(
        self, prompt: str, context: dict[str, Any] | None = None
    ) -> DetectionResult:
        """
        Scans normalized prompt text against compiled YAML rule definitions.
        """
        request_id = context.get("request_id", "unknown") if context else "unknown"
        start_time = time.perf_counter()

        if not self.config.enabled:
            return DetectionResult(
                request_id=request_id,
                detector_name=self.detector_name,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="Detector disabled in configuration.",
                execution_time_ms=0.0,
                status=DetectionStatus.SKIPPED,
                timestamp=RuleBasedDetector._current_timestamp(),
                metadata={},
            )

        try:
            matches: list[dict[str, Any]] = []
            words = re.findall(r"\b\w+\b", prompt.lower())
            view_cache: dict[str, Any] = {VIEW_NORMALIZED: prompt}
            # Soft time budget (DetectorConfig.timeout_ms) for derived views
            # only: matching on the normalized prompt always runs, so the
            # budget can never turn a detectable prompt into a silent pass.
            # Kept per request in view_cache (not on self) so concurrent calls
            # on a shared detector instance never interfere.
            view_cache[_DEADLINE] = start_time + max(self.config.timeout_ms, 1) / 1000.0

            for rule in self._compiled_rules:
                if not rule.get("enabled", True):
                    continue

                matched_text, matched_pattern, match_count, matched_view = (
                    self._match_rule_views(prompt, rule, words, view_cache)
                )

                if match_count > 0:
                    matches.append(
                        {
                            "rule_id": rule["rule_id"],
                            "rule_name": rule["rule_name"],
                            "threat_type": rule["threat_type"],
                            "severity": rule["severity"],
                            "confidence": rule["confidence"],
                            "matched_text": matched_text,
                            "matched_pattern": matched_pattern,
                            "match_count": match_count,
                            "matched_view": matched_view,
                            "category": rule["category"],
                            "priority": rule["priority"],
                            "tags": list(rule["tags"]),
                            "recommendation": rule["recommendation"],
                            "description": rule["description"],
                        }
                    )

            elapsed_time_ms = self._calculate_elapsed_ms(start_time)
            winning_match = (
                min(matches, key=lambda x: x["priority"]) if matches else None
            )
            result = self._build_detection_result(
                winning_match, request_id, elapsed_time_ms
            )
            if _VIEWS_SKIPPED in view_cache:
                # Schema-additive audit hint: derived views were skipped
                # because the detector's time budget was exhausted.
                result.metadata["views_skipped"] = True
            return result

        except (RuleLoadingError, ConfigurationError):
            raise
        except Exception as e:
            raise DetectorExecutionError(
                f"Unexpected runtime failure in detector: {e}"
            ) from e

    def _match_text(
        self, text: str, rule: dict[str, Any], words: list[str]
    ) -> tuple[str, str, int]:
        """
        Runs regex, keyword, and phrase matching for one rule on one text view,
        applying the rule's optional exclusion and context gates.
        """
        if any(p.search(text) for p in rule.get("compiled_exclude_patterns", [])):
            return "", "", 0

        context_patterns = rule.get("compiled_context_patterns", [])
        context_ok = (not context_patterns) or any(
            p.search(text) for p in context_patterns
        )
        context_scope = rule.get("context_scope", _ALL_MATCH_SOURCES)

        matched_text = ""
        matched_pattern = ""
        match_count = 0

        # Regex matching
        if context_ok or "regex" not in context_scope:
            rx_text, rx_pat, rx_count = self._regex_match(text, rule)
            if rx_count > 0:
                matched_text = rx_text
                matched_pattern = rx_pat
                match_count += rx_count

        # Keyword matching
        if context_ok or "keywords" not in context_scope:
            kw_text, kw_pat, kw_count = self._keyword_match(text, rule, words)
            if kw_count > 0:
                match_count += kw_count
                if not matched_text:
                    matched_text = kw_text
                    matched_pattern = kw_pat

        # Phrase matching
        if context_ok or "phrases" not in context_scope:
            ph_text, ph_pat, ph_count = self._phrase_match(text, rule)
            if ph_count > 0:
                match_count += ph_count
                if not matched_text:
                    matched_text = ph_text
                    matched_pattern = ph_pat

        return matched_text, matched_pattern, match_count

    def _match_rule_views(
        self,
        prompt: str,
        rule: dict[str, Any],
        words: list[str],
        view_cache: dict[str, Any],
    ) -> tuple[str, str, int, str]:
        """
        Evaluates a rule on the normalized prompt and, if the rule opts in via
        ``match_views``, on derived read-only views (deobfuscated, reversed,
        rot13).  The first view that yields a hit wins.

        With ``require_obfuscation`` a derived view only counts when it yields
        more hits than its plain-text counterpart, i.e. the match exists only
        because characters were obfuscated; the normalized view itself is
        then not reported as a hit.
        """
        views = rule.get("match_views", _DEFAULT_VIEWS)
        require_obfuscation = rule.get("require_obfuscation", False)

        for view in views:
            if view == VIEW_NORMALIZED:
                if require_obfuscation:
                    continue
                result = self._match_text(prompt, rule, words)
                if result[2] > 0:
                    return result[0], result[1], result[2], view
                continue

            if time.perf_counter() > view_cache.get(_DEADLINE, float("inf")):
                view_cache[_VIEWS_SKIPPED] = "1"
                continue
            text = build_view(view, prompt, view_cache)
            if not text:
                continue
            result = self._match_text(text, rule, re.findall(r"\b\w+\b", text))
            if result[2] == 0:
                continue
            if require_obfuscation:
                plain = view_baseline(view, prompt)
                baseline = self._match_text(
                    plain, rule, re.findall(r"\b\w+\b", plain.lower())
                )
                if result[2] > baseline[2]:
                    return result[0], result[1], result[2] - baseline[2], view
                continue
            return result[0], result[1], result[2], view

        return "", "", 0, VIEW_NORMALIZED

    def _regex_match(self, prompt: str, rule: dict[str, Any]) -> tuple[str, str, int]:
        """
        Executes regular expression matching for a given rule.
        """
        matched_text = ""
        matched_pattern = ""
        match_count = 0
        validators = rule.get("pattern_validators") or []
        for index, pattern in enumerate(rule.get("compiled_patterns", [])):
            validator = validators[index] if index < len(validators) else None
            for match in pattern.finditer(prompt):
                # Optional decode-validation (e.g. Base64 must decode to text).
                if validator is not None and not validator(match.group(0)):
                    continue
                match_count += 1
                if not matched_text:
                    matched_text = match.group(0)
                    matched_pattern = pattern.pattern
        return matched_text, matched_pattern, match_count

    def _keyword_match(
        self, prompt: str, rule: dict[str, Any], words: list[str]
    ) -> tuple[str, str, int]:
        """
        Executes keyword token matching for a given rule.
        """
        matched_text = ""
        matched_pattern = ""
        match_count = 0
        for kw in rule.get("keywords", []):
            if kw.lower() in words:
                match_count += 1
                if not matched_text:
                    matched_text = kw
                    matched_pattern = f"keyword: {kw}"
        return matched_text, matched_pattern, match_count

    def _phrase_match(self, prompt: str, rule: dict[str, Any]) -> tuple[str, str, int]:
        """
        Executes substring phrase matching for a given rule.
        """
        matched_text = ""
        matched_pattern = ""
        match_count = 0
        for phrase in rule.get("phrases", []):
            if phrase.lower() in prompt.lower():
                match_count += 1
                if not matched_text:
                    matched_text = phrase
                    matched_pattern = f"phrase: {phrase}"
        return matched_text, matched_pattern, match_count

    @staticmethod
    def _current_timestamp() -> datetime:
        """
        Returns the current timezone-aware timestamp.
        """
        return datetime.now(timezone.utc)

    def _calculate_elapsed_ms(self, start_time: float) -> float:
        """
        Calculates elapsed time in milliseconds.
        """
        return (time.perf_counter() - start_time) * 1000.0

    def _load_and_compile_rules(self, rule_path: Path) -> list[dict[str, Any]]:
        """
        Reads, parses, and validates the external YAML rules database file.
        """
        if not rule_path.exists():
            raise RuleLoadingError(f"Rule database config file not found: {rule_path}")

        try:
            with rule_path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except Exception as e:
            raise RuleLoadingError(
                f"Failed to read/parse rule YAML database: {e}"
            ) from e

        if not data or "rules" not in data or not isinstance(data["rules"], list):
            raise ConfigurationError(
                "YAML schema error: Missing top-level 'rules' list definition."
            )

        compiled_rules: list[dict[str, Any]] = []

        for index, rule_def in enumerate(data["rules"]):
            # Validate schema constraints
            required_keys = {
                "rule_id",
                "rule_name",
                "description",
                "enabled",
                "threat_type",
                "severity",
                "confidence",
                "category",
                "priority",
                "tags",
                "recommendation",
                "patterns",
            }
            missing_keys = required_keys - rule_def.keys()
            if missing_keys:
                raise ConfigurationError(
                    f"YAML schema validation failed for rule at index {index}. Missing keys: {missing_keys}"
                )

            # Validate Enum types compatibility
            threat_str = rule_def["threat_type"]
            if threat_str not in ThreatType.__members__:
                raise ConfigurationError(
                    f"Invalid threat_type '{threat_str}' in rule {rule_def['rule_id']}. "
                    f"Allowed: {list(ThreatType.__members__.keys())}"
                )

            severity_str = rule_def["severity"]
            if severity_str not in SeverityLevel.__members__:
                raise ConfigurationError(
                    f"Invalid severity '{severity_str}' in rule {rule_def['rule_id']}. "
                    f"Allowed: {list(SeverityLevel.__members__.keys())}"
                )

            # Validate confidence boundaries
            confidence_val = rule_def["confidence"]
            try:
                conf_float = float(confidence_val)
                if not (0.0 <= conf_float <= 1.0):
                    raise ValueError()
            except ValueError:
                raise ConfigurationError(
                    f"Invalid confidence '{confidence_val}' in rule {rule_def['rule_id']}. "
                    "Must be float between 0.0 and 1.0."
                )

            # Validate priority integer
            priority_val = rule_def["priority"]
            if not isinstance(priority_val, int) or priority_val < 0:
                raise ConfigurationError(
                    f"Invalid priority '{priority_val}' in rule {rule_def['rule_id']}. "
                    "Must be non-negative integer."
                )

            # Compile patterns
            patterns_list = rule_def["patterns"]
            if not isinstance(patterns_list, list):
                raise ConfigurationError(
                    f"Invalid patterns schema in rule {rule_def['rule_id']}. "
                    "Must be list of regex strings."
                )

            compiled_patterns = []
            pattern_validators: list[Any] = []
            for pat_entry in patterns_list:
                # A pattern is either a regex string or a mapping
                # {pattern: <regex>, validator: <name>} whose matches must also
                # pass a decode-validation step (see security/text_views.py).
                validator = None
                if isinstance(pat_entry, dict):
                    pat_str = pat_entry.get("pattern")
                    validator_name = pat_entry.get("validator")
                    if not isinstance(pat_str, str):
                        raise ConfigurationError(
                            f"Invalid pattern mapping in rule {rule_def['rule_id']}: "
                            "'pattern' must be a regex string."
                        )
                    if validator_name is not None:
                        if validator_name not in VALIDATORS:
                            raise ConfigurationError(
                                f"Unknown validator '{validator_name}' in rule {rule_def['rule_id']}. "
                                f"Allowed: {sorted(VALIDATORS)}"
                            )
                        validator = VALIDATORS[validator_name]
                else:
                    pat_str = pat_entry
                try:
                    compiled_patterns.append(re.compile(pat_str))
                except (re.error, TypeError) as e:
                    raise RuleLoadingError(
                        f"Regex compilation failure in rule {rule_def['rule_id']} for pattern '{pat_str}': {e}"
                    ) from e
                pattern_validators.append(validator)

            optional_fields = self._compile_optional_fields(rule_def)

            # Create rule container
            rule_entry = {
                "rule_id": rule_def["rule_id"],
                "rule_name": rule_def["rule_name"],
                "description": rule_def["description"],
                "enabled": bool(rule_def["enabled"]),
                "threat_type": threat_str,
                "severity": severity_str,
                "confidence": conf_float,
                "category": rule_def["category"],
                "priority": priority_val,
                "tags": rule_def["tags"],
                "recommendation": rule_def["recommendation"],
                "compiled_patterns": compiled_patterns,
                "keywords": rule_def.get("keywords", []),
                "phrases": rule_def.get("phrases", []),
                "pattern_validators": pattern_validators,
                **optional_fields,
            }
            compiled_rules.append(rule_entry)

        return compiled_rules

    @staticmethod
    def _compile_optional_fields(rule_def: dict[str, Any]) -> dict[str, Any]:
        """
        Validates and compiles the optional, backward-compatible matching
        controls a rule may declare:

        * ``match_views``: text views to evaluate (default ``[normalized]``).
        * ``require_obfuscation``: derived views count only if they match more
          than the plain text does.
        * ``context_patterns`` / ``context_scope``: hits from the listed match
          sources (regex, keywords, phrases) count only when a context regex
          also matches the same text.
        * ``exclude_patterns``: if any matches, the rule does not fire on that
          text view (used to keep information requests out of action rules).
        """
        rule_id = rule_def.get("rule_id", "?")
        fields: dict[str, Any] = {}

        views = rule_def.get("match_views")
        if views is not None:
            if (
                not isinstance(views, list)
                or not views
                or any(v not in SUPPORTED_VIEWS for v in views)
            ):
                raise ConfigurationError(
                    f"Invalid match_views in rule {rule_id}. Allowed: {sorted(SUPPORTED_VIEWS)}"
                )
            fields["match_views"] = tuple(views)

        if "require_obfuscation" in rule_def:
            fields["require_obfuscation"] = bool(rule_def["require_obfuscation"])

        for key in ("context_patterns", "exclude_patterns"):
            raw = rule_def.get(key)
            if raw is None:
                continue
            if not isinstance(raw, list):
                raise ConfigurationError(
                    f"Invalid {key} in rule {rule_id}. Must be list of regex strings."
                )
            try:
                fields[f"compiled_{key}"] = [re.compile(p) for p in raw]
            except (re.error, TypeError) as e:
                raise RuleLoadingError(
                    f"Regex compilation failure in rule {rule_id} for {key}: {e}"
                ) from e

        scope = rule_def.get("context_scope")
        if scope is not None:
            if not isinstance(scope, list) or any(
                s not in _ALL_MATCH_SOURCES for s in scope
            ):
                raise ConfigurationError(
                    f"Invalid context_scope in rule {rule_id}. Allowed: {list(_ALL_MATCH_SOURCES)}"
                )
            fields["context_scope"] = tuple(scope)

        return fields

    def _build_detection_result(
        self,
        winning_match: dict[str, Any] | None,
        request_id: str,
        elapsed_time_ms: float,
    ) -> DetectionResult:
        if winning_match is None:
            return DetectionResult(
                request_id=request_id,
                detector_name=self.detector_name,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="",
                execution_time_ms=elapsed_time_ms,
                status=DetectionStatus.SUCCESS,
                timestamp=RuleBasedDetector._current_timestamp(),
                metadata={},
            )

        try:
            threat_enum = ThreatType[winning_match["threat_type"]]
        except KeyError:
            threat_enum = self.default_threat_type

        try:
            severity_enum = SeverityLevel[winning_match["severity"]]
        except KeyError:
            severity_enum = self.default_severity

        meta = {
            "rule_id": winning_match["rule_id"],
            "rule_name": winning_match["rule_name"],
            "matched_pattern": winning_match["matched_pattern"],
            "match_count": winning_match["match_count"],
            "category": winning_match["category"],
            "attack_category": winning_match["category"],
            "matched_rule": f"{winning_match['rule_id']}: {winning_match['rule_name']}",
            "matched_phrase": winning_match["matched_text"],
            "confidence": winning_match["confidence"],
            "severity": winning_match["severity"],
            "priority": winning_match["priority"],
            "tags": winning_match["tags"],
            "recommendation": winning_match["recommendation"],
            "matched_view": winning_match.get("matched_view", VIEW_NORMALIZED),
        }

        evidence = (
            f"Triggered rule '{winning_match['rule_name']}' (ID: {winning_match['rule_id']}). "
            f"Pattern matched: '{winning_match['matched_pattern']}'."
        )

        return DetectionResult(
            request_id=request_id,
            detector_name=self.detector_name,
            threat_type=threat_enum,
            severity=severity_enum,
            confidence=winning_match["confidence"],
            matched_text=winning_match["matched_text"],
            evidence=evidence,
            execution_time_ms=elapsed_time_ms,
            status=DetectionStatus.SUCCESS,
            timestamp=RuleBasedDetector._current_timestamp(),
            metadata=meta,
        )
