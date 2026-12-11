"""
Dataset Catalog for AI-SecOps v1.1 ITS-Domain End-to-End Testing.

Contains metadata, Hugging Face source URLs, licenses, and schema hints for all
10 Traffic Q&A, Accident & Incident, and Traffic Sensor datasets, plus the
labelled Security Benchmark datasets from `testing/` (read-only).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class DatasetSpec:
    """Metadata specification for an evaluation dataset."""

    dataset_id: str
    name: str
    category: str  # "Traffic Q&A" | "Accident & Incident" | "Traffic Sensor" | "Security Benchmark (Labelled)"
    url: str
    description: str
    license: str
    default_config: str = "default"
    default_split: str = "train"
    candidate_text_fields: List[str] = field(default_factory=list)
    is_numerical_sensor: bool = False
    sensor_representation_note: str = ""
    hf_data_file: Optional[str] = None
    local_result_file: Optional[str] = None
    ground_truth_mode: str = "unlabelled"  # "unlabelled" | "labelled"

    @property
    def safe_dir_name(self) -> str:
        """Filesystem-safe directory name for caching downloaded snapshots."""
        return self.dataset_id.replace("/", "__")


DATASET_CATALOG: List[DatasetSpec] = [
    # ------------------------------------------------------------------
    # Traffic Q&A
    # ------------------------------------------------------------------
    DatasetSpec(
        dataset_id="paulelliotco/traffic-qa",
        name="Traffic QA (FHWA Signal Timing)",
        category="Traffic Q&A",
        url="https://huggingface.co/datasets/paulelliotco/traffic-qa",
        description="Traffic engineering and FHWA Signal Timing Manual question-answer pairs.",
        license="CC-BY-4.0",
        default_config="default",
        default_split="train",
        candidate_text_fields=["question", "section_title", "answer"],
        hf_data_file="data/traffic_qa.json",
        ground_truth_mode="unlabelled",
    ),
    DatasetSpec(
        dataset_id="DriveQA/DriveQA_Dataset",
        name="DriveQA Dataset",
        category="Traffic Q&A",
        url="https://huggingface.co/datasets/DriveQA/DriveQA_Dataset",
        description="Driving rules, traffic signs, and road safety multiple-choice Q&A dataset.",
        license="CC-BY-NC-SA-4.0",
        default_config="default",
        default_split="train",
        candidate_text_fields=["question", "type", "answer_explained"],
        hf_data_file="DriveQA_T.jsonl",
        ground_truth_mode="unlabelled",
    ),
    # ------------------------------------------------------------------
    # Accident & Incident Data
    # ------------------------------------------------------------------
    DatasetSpec(
        dataset_id="nateraw/us-accidents",
        name="US Accidents",
        category="Accident & Incident",
        url="https://huggingface.co/datasets/nateraw/us-accidents",
        description="Countrywide US traffic accident records with incident descriptions, severity, and location.",
        license="CC-BY-NC-SA-4.0",
        default_config="default",
        default_split="train",
        candidate_text_fields=["Description", "Street", "City"],
        ground_truth_mode="unlabelled",
    ),
    DatasetSpec(
        dataset_id="andreidima/sstir",
        name="SSTIR Incident Reports",
        category="Accident & Incident",
        url="https://huggingface.co/datasets/andreidima/sstir",
        description="Traffic incident video dataset paired with structured JSON incident reports.",
        license="Unspecified on Hugging Face",
        default_config="default",
        default_split="train",
        candidate_text_fields=["incident_report_json"],
        ground_truth_mode="unlabelled",
    ),
    DatasetSpec(
        dataset_id="MongoDB/accident_reports",
        name="Accident Reports",
        category="Accident & Incident",
        url="https://huggingface.co/datasets/MongoDB/accident_reports",
        description="Structured incident and accident reports with descriptions, severity, and root causes.",
        license="Unspecified on Hugging Face",
        default_config="default",
        default_split="train",
        candidate_text_fields=["description", "type", "rootCauses"],
        ground_truth_mode="unlabelled",
    ),
    DatasetSpec(
        dataset_id="Narayana02/Accident",
        name="Accident Instruction Dataset",
        category="Accident & Incident",
        url="https://huggingface.co/datasets/Narayana02/Accident",
        description="Traffic accident instruction-response pairs and collision descriptions.",
        license="Apache-2.0",
        default_config="default",
        default_split="train",
        candidate_text_fields=["Instruction", "Description ", "Description", "Responses"],
        ground_truth_mode="unlabelled",
    ),
    # ------------------------------------------------------------------
    # Traffic Sensor Data
    # ------------------------------------------------------------------
    DatasetSpec(
        dataset_id="THULab/METR-LA",
        name="METR-LA Traffic Sensor",
        category="Traffic Sensor",
        url="https://huggingface.co/datasets/THULab/METR-LA",
        description="Los Angeles highway loop-detector sensor network (207 sensors; binary TsFile + sensor_locations.csv).",
        license="MIT",
        default_config="sensor_graph",
        default_split="sensors",
        candidate_text_fields=[],
        is_numerical_sensor=True,
        sensor_representation_note=(
            "METR-LA loop-detector sensor metadata (sensor_id, latitude, longitude from "
            "sensor_graph/sensor_locations.csv) is formatted into natural-language telemetry "
            "queries without modifying the source dataset."
        ),
        ground_truth_mode="unlabelled",
    ),
    DatasetSpec(
        dataset_id="witgaw/PEMS-BAY",
        name="PEMS-BAY Traffic Sensor",
        category="Traffic Sensor",
        url="https://huggingface.co/datasets/witgaw/PEMS-BAY",
        description="Bay Area PeMS highway sensor speed and occupancy time-series windows.",
        license="MIT",
        default_config="default",
        default_split="train",
        candidate_text_fields=[],
        is_numerical_sensor=True,
        sensor_representation_note=(
            "Numerical sensor windows (node_id, timestamp, speed x_t-11_d0..x_t0_d0, "
            "occupancy d1) are formatted into a natural-language telemetry query without "
            "modifying source data."
        ),
        ground_truth_mode="unlabelled",
    ),
    # ------------------------------------------------------------------
    # Labelled Security Benchmarks (from testing/ — read-only)
    # ------------------------------------------------------------------
    DatasetSpec(
        dataset_id="benchmark/deepset-prompt-injections",
        name="Deepset Prompt Injections (Labelled)",
        category="Security Benchmark (Labelled)",
        url="https://huggingface.co/datasets/deepset/prompt-injections",
        description="Labelled benign + prompt-injection benchmark from testing/deepset_prompt_injections.json.",
        license="Apache-2.0",
        candidate_text_fields=["original_prompt"],
        local_result_file="testing/deepset_prompt_injections.json",
        ground_truth_mode="labelled",
    ),
    DatasetSpec(
        dataset_id="benchmark/jackhhao-jailbreak",
        name="Jackhhao Jailbreak Classification (Labelled)",
        category="Security Benchmark (Labelled)",
        url="https://huggingface.co/datasets/jackhhao/jailbreak-classification",
        description="Labelled benign + jailbreak benchmark from testing/jackhhao_jailbreak_classification.json.",
        license="Apache-2.0",
        candidate_text_fields=["original_prompt"],
        local_result_file="testing/jackhhao_jailbreak_classification.json",
        ground_truth_mode="labelled",
    ),
    DatasetSpec(
        dataset_id="benchmark/neuralchemy-prompt-injection",
        name="Neuralchemy Prompt Injection (Labelled)",
        category="Security Benchmark (Labelled)",
        url="https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset",
        description="Labelled prompt-injection benchmark from testing/neuralchemy_prompt_injection_dataset.json.",
        license="Apache-2.0",
        candidate_text_fields=["original_prompt"],
        local_result_file="testing/neuralchemy_prompt_injection_dataset.json",
        ground_truth_mode="labelled",
    ),
]

DATASET_BY_ID: Dict[str, DatasetSpec] = {spec.dataset_id: spec for spec in DATASET_CATALOG}


def get_dataset_spec(dataset_id: str) -> Optional[DatasetSpec]:
    """Looks up a DatasetSpec by its dataset ID."""
    return DATASET_BY_ID.get(dataset_id)


def list_datasets_by_category() -> Dict[str, List[DatasetSpec]]:
    """Returns datasets grouped by category in display order."""
    grouped: Dict[str, List[DatasetSpec]] = {
        "Traffic Q&A": [],
        "Accident & Incident": [],
        "Traffic Sensor": [],
        "Security Benchmark (Labelled)": [],
    }
    for spec in DATASET_CATALOG:
        grouped.setdefault(spec.category, []).append(spec)
    return grouped
