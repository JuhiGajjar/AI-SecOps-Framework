# legacy/ — archived v1.0 modules

AI-SecOps v1.1 is an **LLM Security Decision Engine**: it analyzes a prompt and
returns `ALLOW` or `BLOCK` without calling a language model.

```
Input Validator → Prompt Firewall → Risk Engine → Policy Engine → ALLOW / BLOCK
```

The four v1.0 stages that only make sense when the framework also *calls* an LLM
were removed from the runtime and archived here, unchanged apart from their
import paths (`llm.*` → `legacy.llm.*`, etc.):

| v1.0 module | archived at | why removed |
|---|---|---|
| Prompt Builder (`llm/prompt_builder.py`) | `legacy/llm/prompt_builder.py` | wrapped the prompt for an LLM call |
| Prompt Hardener (`prompt_hardener/`) | `legacy/prompt_hardener/` | rewrote the prompt before an LLM call |
| LLM Provider (`llm/base_provider.py`, `llm/groq_provider.py`) | `legacy/llm/` | called Groq; required `GROQ_API_KEY` |
| Output Guard (`output_guard/`) | `legacy/output_guard/` | scanned the LLM's *response* |
| demo target app (`target_app/`) | `legacy/target_app/` | Groq-backed demo chatbot |

Configuration that belonged to these modules moved too:

* `config/prompts.yaml` → `legacy/config/prompts.yaml`
* `output_guard:` section of `config/security_policy.yaml` → `legacy/config/output_guard_policy.yaml`
* LLM settings (`GROQ_API_KEY`, `MODEL_NAME`, `TEMPERATURE`, `MAX_TOKENS`) → `legacy/llm/settings.py`

Optional dependencies: `pip install -r requirements/legacy.txt`.
Archived tests: `python -m pytest legacy/tests` (not part of the core suite; two
Output Guard tests were already failing on v1 before the move and still fail).
