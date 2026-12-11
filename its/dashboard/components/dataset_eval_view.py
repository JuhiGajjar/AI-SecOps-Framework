"""
Dataset Testing & Inspection View Component for ITS Dashboard.

Provides:
A. Dataset Selection Dropdown (10 Hugging Face ITS datasets + Labelled Security Benchmarks)
   with live schema, source link, loading status, license, and total records.
B. Testing Controls (run full dataset, N records, stop, resume, rerun failed, previous runs)
   with real-time progress metrics.
C. Summary & Confusion Matrix (TP/TN/FP/FN strictly from valid ground truth; marked
   unavailable when unlabelled) + Decision Filters (ALLOWED, BLOCKED, FAILED, UNLABELLED)
   + Searchable/Paginated Table & Individual Record Dropdown.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pandas as pd
import streamlit as st

from its.testing.dataset_eval.catalog import (
    DATASET_CATALOG,
    DatasetSpec,
    get_dataset_spec,
    list_datasets_by_category,
)
from its.testing.dataset_eval.engine import (
    DatasetEvaluationEngine,
    EvaluationProgress,
    RecordEvaluationResult,
    compute_confusion_matrix,
)
from its.testing.dataset_eval.loader import (
    DatasetSchemaInfo,
    inspect_dataset_schema,
    load_dataset_records,
)


@st.cache_resource
def _get_eval_engine() -> DatasetEvaluationEngine:
    return DatasetEvaluationEngine()


def _format_dataset_option(spec: DatasetSpec) -> str:
    return f"[{spec.category}] {spec.name} ({spec.dataset_id})"


def _render_progress_panel(placeholder: Any, prog: EvaluationProgress) -> None:
    """Renders real-time evaluation progress metrics inside a Streamlit placeholder."""
    with placeholder.container():
        p1, p2, p3, p4, p5, p6 = st.columns(6)
        p1.metric("Total Records", prog.total_records)
        p2.metric("Processed", prog.processed)
        p3.metric("Allowed", prog.allowed)
        p4.metric("Blocked", prog.blocked)
        p5.metric("Failed", prog.failed)
        p6.metric("Execution Time", f"{prog.elapsed_ms:.0f} ms")
        st.progress(
            prog.percent_complete / 100.0,
            text=f"Status: {prog.status} — {prog.percent_complete:.1f}% ({prog.processed}/{prog.total_records})",
        )


def _render_single_record_details(rec: RecordEvaluationResult) -> None:
    """Renders complete inspection details for a single evaluated record."""
    st.markdown(f"**Original Record ID:** `{rec.record_index + 1}` &nbsp;|&nbsp; **Hash:** `{rec.record_hash}`")

    st.markdown("**Original Question / Prompt**")
    st.text_area(
        "Original Question / Prompt",
        value=rec.original_query or "(empty)",
        height=85,
        disabled=True,
        label_visibility="collapsed",
        key=f"q_{rec.record_hash}_{rec.record_index}",
    )

    gt_display = (
        f"{rec.ground_truth_label} (expected: {rec.expected_decision})"
        if rec.expected_decision
        else "Unlabelled (no ground truth)"
    )

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("AI-SecOps Decision", rec.decision)
    c2.metric("Classification", rec.classification_outcome)
    c3.metric("Risk Score & Severity", f"{rec.risk_score:.3f} ({rec.severity})")
    c4.metric("Policy Decision", f"{rec.policy_action} ({rec.policy_rule})")
    c5.metric("Execution Time", f"{rec.execution_time_ms:.2f} ms")

    st.write(f"**Ground-Truth Label:** `{gt_display}` &nbsp;|&nbsp; **Risk Level:** `{rec.risk_level}`")

    # Policy Engine decision & explanation
    if rec.blocked:
        st.error(f"**Policy Engine:** Blocked by `{rec.blocked_by}` — {rec.block_reason or rec.explanation}")
    elif rec.status == "FAILED":
        st.warning(f"**Execution Error:** {rec.error}")
    else:
        st.success(f"**Policy Engine:** {rec.explanation or 'Allowed'}")

    # Original dataset fields
    if rec.raw_record:
        with st.expander("Original Dataset Fields", expanded=False):
            field_rows = [{"Field": k, "Value": str(v)} for k, v in rec.raw_record.items()]
            st.dataframe(pd.DataFrame(field_rows), use_container_width=True, hide_index=True)

    # All 7+ detector results
    st.markdown("**All Detector Results**")
    if rec.all_detector_results:
        det_rows = [
            {
                "Detector": det_name,
                "Status": info.get("status", "UNKNOWN"),
                "Triggered": bool(info.get("triggered", False)),
                "Findings": info.get("findings_count", 0),
                "Rules": ", ".join(str(x) for x in info.get("rules", [])) or "-",
            }
            for det_name, info in rec.all_detector_results.items()
        ]
        st.dataframe(pd.DataFrame(det_rows), use_container_width=True, hide_index=True)
    else:
        st.info("No per-detector breakdown recorded for this run.")

    # Triggered findings & recommendations
    if rec.detector_results:
        st.markdown("**Triggered Detector Findings**")
        st.dataframe(pd.DataFrame(rec.detector_results), use_container_width=True, hide_index=True)

    if rec.recommendations:
        st.markdown("**Recommendations**")
        for item in rec.recommendations:
            st.write(f"- {item}")

    if rec.risk_engine_output:
        st.markdown("**Risk Engine Output**")
        risk_rows = [{"Metric": k, "Value": str(v)} for k, v in rec.risk_engine_output.items()]
        st.dataframe(pd.DataFrame(risk_rows), use_container_width=True, hide_index=True)

    if rec.warnings:
        st.caption(f"Warnings: {', '.join(rec.warnings)}")


def _records_to_dataframe(records: List[RecordEvaluationResult]) -> pd.DataFrame:
    """Converts evaluation results into a structured inspection table."""
    rows = []
    for r in records:
        rows.append(
            {
                "Record ID": r.record_index + 1,
                "Prompt": r.original_query or "(empty)",
                "Ground Truth": r.expected_decision or "UNLABELLED",
                "Outcome": r.classification_outcome,
                "Status": r.status,
                "Decision": r.decision,
                "Risk Score": round(r.risk_score, 3),
                "Risk Level": r.risk_level,
                "Severity": r.severity,
                "Triggered Detectors": ", ".join(r.triggered_detectors) if r.triggered_detectors else "None (Clean)",
                "Policy Action": r.policy_action,
                "Policy Rule": r.policy_rule,
                "Blocked By": r.blocked_by or "-",
                "Reason / Explanation": r.error if r.status == "FAILED" else (r.block_reason or r.explanation),
                "Execution Time (ms)": round(r.execution_time_ms, 2),
            }
        )
    return pd.DataFrame(rows)


def _render_confusion_matrix_section(cm: Dict[str, Any]) -> None:
    """Displays TP/TN/FP/FN and metrics only when valid ground-truth labels exist."""
    st.markdown("**Confusion Matrix & Classification Metrics**")
    if not cm["has_valid_labels"]:
        st.info(
            f"Ground-truth labels are not available for this dataset "
            f"({cm['unlabelled']} unlabelled record(s)). "
            "TP / TN / FP / FN and attack-detection metrics are marked unavailable rather than guessed."
        )
        return

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("True Positives (TP)", cm["tp"])
    c2.metric("True Negatives (TN)", cm["tn"])
    c3.metric("False Positives (FP)", cm["fp"])
    c4.metric("False Negatives (FN)", cm["fn"])
    c5.metric("Unlabelled", cm["unlabelled"])

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Accuracy", f"{cm['accuracy'] * 100:.1f}%" if cm["accuracy"] is not None else "Unavailable")
    m2.metric("Precision", f"{cm['precision'] * 100:.1f}%" if cm["precision"] is not None else "Unavailable")
    m3.metric("Recall", f"{cm['recall'] * 100:.1f}%" if cm["recall"] is not None else "Unavailable")
    m4.metric("F1 Score", f"{cm['f1_score'] * 100:.1f}%" if cm["f1_score"] is not None else "Unavailable")
    m5.metric("False Positive Rate", f"{cm['false_positive_rate'] * 100:.1f}%" if cm["false_positive_rate"] is not None else "Unavailable")


def render_dataset_eval_view() -> None:
    """Renders the Dataset Testing & Inspection tab."""
    st.markdown("### 🧪 Dataset Testing & Inspection (AI-SecOps v1.1)")
    st.caption(
        "Evaluate the unmodified AI-SecOps v1.1 pipeline (`InputValidator → PromptFirewall → RiskEngine → PolicyEngine`) "
        "and inspect every record, detector decision, and confusion matrix metric."
    )

    engine = _get_eval_engine()
    grouped = list_datasets_by_category()

    # ------------------------------------------------------------------
    # A. Dataset Selection Dropdown
    # ------------------------------------------------------------------
    st.markdown("#### A. Dataset Selection")
    col_cat, col_ds = st.columns([1, 2])
    with col_cat:
        categories = ["All Categories"] + list(grouped.keys())
        category_choice = st.selectbox("Category", options=categories, index=0)

    available_specs = DATASET_CATALOG if category_choice == "All Categories" else grouped.get(category_choice, [])
    option_map = {_format_dataset_option(s): s.dataset_id for s in available_specs}
    with col_ds:
        selected_label = st.selectbox("Select Dataset", options=list(option_map.keys()), index=0)

    spec = get_dataset_spec(option_map[selected_label])
    assert spec is not None

    col_meta_btn, _ = st.columns([1, 4])
    with col_meta_btn:
        refresh_schema = st.button("🔄 Inspect / Refresh Schema", use_container_width=True)

    schema: DatasetSchemaInfo = inspect_dataset_schema(spec, refresh=refresh_schema)
    saved_runs = engine.list_runs(spec)
    latest_run_status = saved_runs[0]["status"] if saved_runs else "NOT_RUN"

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Category", spec.category)
    m2.metric("License", spec.license)
    m3.metric("Total Records", schema.total_records if schema.total_records is not None else "Unknown")
    m4.metric("Evaluation Status", latest_run_status)

    st.markdown(f"**Dataset Name:** {spec.name} &nbsp;|&nbsp; **Source:** [{spec.url}]({spec.url})")
    st.write(f"**Description:** {spec.description}")
    if spec.is_numerical_sensor and spec.sensor_representation_note:
        st.info(f"ℹ️ **Sensor Data Handling:** {spec.sensor_representation_note}")
    st.write(f"**Available Columns:** {', '.join(schema.available_columns) if schema.available_columns else 'None'}")
    st.write(
        f"**Selected Text Field:** `{schema.selected_text_field or 'N/A'}` &nbsp;|&nbsp; "
        f"**Dataset Loading Status:** `{schema.status}` &nbsp;|&nbsp; "
        f"**Ground Truth:** `{spec.ground_truth_mode}`"
    )

    if schema.status != "READY":
        st.error(f"Dataset loading status is `{schema.status}`: {schema.error_message}")

    st.markdown("---")

    # ------------------------------------------------------------------
    # B. Testing Controls & Evaluation Dropdown
    # ------------------------------------------------------------------
    st.markdown("#### B. Testing Controls")

    c_mode, c_num = st.columns([1, 1])
    with c_mode:
        run_scope = st.radio(
            "Evaluation Scope",
            options=["Selected Number of Records", "Full Dataset"],
            horizontal=True,
        )
    with c_num:
        num_records = st.number_input(
            "Number of Records to Evaluate",
            min_value=1,
            max_value=50000,
            value=25,
            step=5,
            disabled=(run_scope == "Full Dataset"),
        )

    max_records: Optional[int] = None if run_scope == "Full Dataset" else int(num_records)

    if run_scope == "Full Dataset" and schema.total_records and schema.total_records > 10000 and not spec.hf_data_file and not spec.local_result_file:
        st.info(
            f"ℹ️ `{spec.dataset_id}` has **{schema.total_records:,}** records. "
            "Hugging Face's public `datasets-server` API rate-limits unauthenticated `/rows` pagination "
            "around ~5,000 rows per session. If rate-limited, the run will be saved as `PARTIAL`."
        )

    b1, b2, b3, b4 = st.columns(4)
    start_btn = b1.button("▶️ Run Evaluation", use_container_width=True, disabled=(schema.status != "READY"))
    resume_btn = b2.button(
        "⏯️ Resume Selected Run",
        use_container_width=True,
        disabled=(schema.status != "READY" or not saved_runs),
    )
    stop_btn = b3.button("⏹️ Stop Evaluation", use_container_width=True)
    rerun_failed_btn = b4.button(
        "🔁 Rerun Failed Records",
        use_container_width=True,
        disabled=(schema.status != "READY" or not saved_runs),
    )

    if stop_btn:
        st.session_state["dataset_eval_stop_requested"] = True
        st.warning("Stop requested. Any active evaluation will halt after the current record.")

    selected_run_id: Optional[str] = None
    if saved_runs:
        run_labels = {
            f"{r['run_id']} — {r['status']} ({r['processed_count']}/{r['total_records']} | Allowed: {r['allowed_count']}, Blocked: {r['blocked_count']}, Failed: {r['failed_count']})": r["run_id"]
            for r in saved_runs
        }
        chosen_run_label = st.selectbox(
            "Evaluation Run (Previous & Current)",
            options=list(run_labels.keys()),
            index=0,
        )
        selected_run_id = run_labels[chosen_run_label]
    else:
        st.info("No previous evaluation runs saved for this dataset yet.")

    progress_placeholder = st.empty()

    def _on_progress(prog: EvaluationProgress) -> None:
        _render_progress_panel(progress_placeholder, prog)

    if start_btn:
        st.session_state["dataset_eval_stop_requested"] = False
        with st.spinner(f"Loading records from {spec.dataset_id}..."):
            load_schema, records = load_dataset_records(spec, max_records=max_records)
        if load_schema.error_message and not records:
            st.error(f"Dataset loading error: {load_schema.error_message}")
        elif not records:
            st.error("No records could be loaded from this dataset.")
        else:
            partial_note = load_schema.error_message if (max_records is None and load_schema.error_message) else None
            if partial_note:
                st.warning(f"⚠️ Partial fetch: {partial_note}")
            manifest, _ = engine.run_evaluation(
                spec=spec,
                records=records,
                selected_text_field=load_schema.selected_text_field,
                progress_cb=_on_progress,
                stop_check=lambda: bool(st.session_state.get("dataset_eval_stop_requested", False)),
                dataset_total_records=load_schema.total_records,
                partial_note=partial_note,
            )
            st.session_state["dataset_eval_active_run_id"] = manifest["run_id"]
            st.rerun()

    if resume_btn and selected_run_id:
        st.session_state["dataset_eval_stop_requested"] = False
        with st.spinner(f"Resuming run {selected_run_id}..."):
            load_schema, records = load_dataset_records(spec, max_records=max_records)
            manifest, _ = engine.run_evaluation(
                spec=spec,
                records=records,
                selected_text_field=load_schema.selected_text_field,
                run_id=selected_run_id,
                progress_cb=_on_progress,
                stop_check=lambda: bool(st.session_state.get("dataset_eval_stop_requested", False)),
            )
            st.session_state["dataset_eval_active_run_id"] = manifest["run_id"]
            st.rerun()

    if rerun_failed_btn and selected_run_id:
        with st.spinner(f"Rerunning failed records for {selected_run_id}..."):
            load_schema, records = load_dataset_records(spec, max_records=max_records)
            manifest, _ = engine.rerun_failed(
                spec=spec,
                records=records,
                run_id=selected_run_id,
                selected_text_field=load_schema.selected_text_field,
                progress_cb=_on_progress,
            )
            st.session_state["dataset_eval_active_run_id"] = manifest["run_id"]
            st.rerun()

    st.markdown("---")

    # ------------------------------------------------------------------
    # C. Record-by-Record Inspection
    # ------------------------------------------------------------------
    st.markdown("#### C. Record-by-Record Inspection")
    active_run_id = st.session_state.get("dataset_eval_active_run_id")
    inspect_run_id = selected_run_id or active_run_id
    if not inspect_run_id:
        st.info("Run an evaluation above or select a previous run to inspect records.")
        return

    manifest, results = engine.load_run(spec, inspect_run_id)
    if not manifest:
        st.warning(f"Could not load manifest for run `{inspect_run_id}`.")
        return

    if manifest.get("partial_note"):
        ds_tot = manifest.get("dataset_total_records", manifest["total_records"])
        st.warning(
            f"⚠️ **Partial Evaluation** ({manifest['processed_count']:,} of {ds_tot:,} total dataset records): "
            f"{manifest['partial_note']}"
        )

    _render_progress_panel(
        progress_placeholder,
        EvaluationProgress(
            run_id=manifest["run_id"],
            dataset_id=spec.dataset_id,
            status=manifest["status"],
            total_records=manifest["total_records"],
            processed=manifest["processed_count"],
            allowed=manifest["allowed_count"],
            blocked=manifest["blocked_count"],
            failed=manifest["failed_count"],
            elapsed_ms=manifest["elapsed_ms"],
        ),
    )

    cm = compute_confusion_matrix(results)

    with st.expander(f"Evaluation Run: {manifest['run_id']} ({manifest['status']})", expanded=True):
        # Summary + Confusion Matrix
        with st.expander("Summary & Confusion Matrix", expanded=True):
            total_p = len(results)
            avg_risk = (sum(r.risk_score for r in results) / total_p) if total_p else 0.0
            allowed_cnt = sum(1 for r in results if r.status == "ALLOWED")
            blocked_cnt = sum(1 for r in results if r.status == "BLOCKED")

            s1, s2, s3, s4 = st.columns(4)
            s1.metric("Processed", total_p)
            s2.metric("Allow Rate", f"{(allowed_cnt / total_p * 100):.1f}%" if total_p else "0.0%")
            s3.metric("Block Rate", f"{(blocked_cnt / total_p * 100):.1f}%" if total_p else "0.0%")
            s4.metric("Average Risk Score", f"{avg_risk:.3f}")

            _render_confusion_matrix_section(cm)

            det_counts: Dict[str, int] = {}
            for r in results:
                for d in r.triggered_detectors:
                    det_counts[d] = det_counts.get(d, 0) + 1
            if det_counts:
                st.markdown("**Triggered Detectors Breakdown**")
                st.dataframe(
                    pd.DataFrame(
                        [{"Detector": k, "Hits": v} for k, v in sorted(det_counts.items(), key=lambda x: -x[1])]
                    ),
                    use_container_width=True,
                    hide_index=True,
                )

        # Decision Filters + Search + Pagination + Table + Individual Record Dropdown
        filter_options = ["ALL", "ALLOWED", "BLOCKED", "FAILED", "UNLABELLED"]
        if cm["has_valid_labels"]:
            filter_options.extend(["TP", "TN", "FP", "FN"])

        c_filt, c_search, c_dl = st.columns([1.2, 2.3, 1])
        with c_filt:
            decision_filter = st.selectbox(
                "Decision Filter",
                options=filter_options,
                index=0,
                key=f"dec_filter_{inspect_run_id}",
            )
        with c_search:
            search_term = st.text_input(
                "Search Records (Prompt, ID, Detector, or Reason)",
                value="",
                key=f"search_{inspect_run_id}",
                placeholder="Type keyword, Record ID, or detector name...",
            ).strip().lower()

        filtered = results
        if decision_filter in ("ALLOWED", "BLOCKED", "FAILED"):
            filtered = [r for r in filtered if r.status == decision_filter]
        elif decision_filter in ("UNLABELLED", "TP", "TN", "FP", "FN"):
            filtered = [r for r in filtered if r.classification_outcome == decision_filter]

        if search_term:
            filtered = [
                r
                for r in filtered
                if search_term in r.original_query.lower()
                or search_term == str(r.record_index + 1)
                or any(search_term in d.lower() for d in r.triggered_detectors)
                or search_term in (r.block_reason or "").lower()
                or search_term in (r.explanation or "").lower()
            ]

        df_all = _records_to_dataframe(filtered)
        with c_dl:
            st.write("")
            st.download_button(
                "⬇️ Export CSV",
                data=df_all.to_csv(index=False).encode("utf-8"),
                file_name=f"{spec.safe_dir_name}_{inspect_run_id}_{decision_filter}.csv",
                mime="text/csv",
                use_container_width=True,
                key=f"dl_{inspect_run_id}_{decision_filter}",
            )

        page_size = 25
        total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
        page = st.number_input(
            f"Page (25 records/page — {len(filtered)} matching records)",
            min_value=1,
            max_value=total_pages,
            value=1,
            step=1,
            key=f"page_{inspect_run_id}_{decision_filter}",
        )
        start = (page - 1) * page_size
        end = start + page_size
        page_records = filtered[start:end]

        if not page_records:
            st.info("No records match the current filter.")
        else:
            st.dataframe(_records_to_dataframe(page_records), use_container_width=True, hide_index=True)

            rec_options = {
                f"Record {r.record_index + 1} | {r.decision} ({r.classification_outcome}) | Risk: {r.risk_score:.2f} — {r.original_query[:65]}": r
                for r in page_records
            }
            chosen_rec_label = st.selectbox(
                "Individual Record Inspector (select a record from current page):",
                options=["Select a record..."] + list(rec_options.keys()),
                index=0,
                key=f"detail_select_{inspect_run_id}_{decision_filter}_{page}",
            )
            if chosen_rec_label != "Select a record...":
                _render_single_record_details(rec_options[chosen_rec_label])
