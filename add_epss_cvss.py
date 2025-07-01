import sys
import time
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Optional, Any, List, Tuple

import pandas as pd
import requests
from tqdm import tqdm

# -------------------------------- Configuration -------------------------------- #
INPUT_CSV: Path = Path("Data_Files/May/all_merged_02_06.csv") 
OUTPUT_CSV: Path = Path("Data_Files/May/all_features_02_06.csv")
API_KEY: str = os.getenv("NVD_API_KEY")
if not API_KEY:
    raise ValueError("Missing NVD_API_KEY in environment variables")

SAVE_PROGRESS_EVERY: int = 100  

# CVSS settings
NVD_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PUBLIC_API_DELAY_SECONDS: int = 7  # seconds between unauthenticated requests
MAX_BACKOFF_SECONDS: int = 300  # cap exponential back‑off at 5 minutes
BASE_HEADERS: Dict[str, str] = {"User-Agent": "metrics-fetcher/1.0"}

# EPSS settings
EPSS_URL: str = "https://api.first.org/data/v1/epss"
MAX_EPSS_LOOKBACK_DAYS: int = 30  # days to look back / forwards for EPSS score

cvss_cache: Dict[str, Optional[Dict[str, Any]]] = {}
epss_cache: Dict[Tuple[str, str], Optional[float]] = {}

APPEND_COLUMNS: List[str] = [
    # EPSS
    "epss_score",
    "epss_status",
    # CVSS
    "description",
    "cvss_version",
    "cvss_score",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
    # Usability
    "usable",
]

REQUIRED_FIELDS: List[str] = [
    "epss_score",
    "cvss_score",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
]

CVSS_FIELDS: List[str] = [
    "description",
    "cvss_version",
    "cvss_score",
    "attack_vector",
    "attack_complexity",
    "privileges_required",
    "user_interaction",
    "scope",
    "confidentiality_impact",
    "integrity_impact",
    "availability_impact",
]


# -------------------------------- EPSS -------------------------------- #

def fetch_epss_score(cve_id: str, date_iso: str) -> Optional[float]:
    cache_key: Tuple[str, str] = (cve_id, date_iso)

    if cache_key in epss_cache:
        return epss_cache[cache_key]

    try:
        response = requests.get(EPSS_URL, params = {"cve": cve_id, "date": date_iso}, timeout = 10)

        if response.status_code == 429:
            time.sleep(60)
            return fetch_epss_score(cve_id, date_iso)

        if response.status_code != 200:
            epss_cache[cache_key] = None
            return None

        data: List[Any] = response.json().get("data", [])
        score: Optional[float] = float(data[0].get("epss", 0.0)) if data else None
        epss_cache[cache_key] = score
        return score

    except Exception:
        epss_cache[cache_key] = None
        return None


def fetch_epss_fallback(cve_id: str, date_iso: str, max_days: int = MAX_EPSS_LOOKBACK_DAYS) -> Optional[float]:
    base_date = datetime.fromisoformat(date_iso)

    previous_score: Optional[float] = None
    next_score: Optional[float] = None

    for delta in range(1, max_days + 1):
        lookback_date = (base_date - timedelta(days = delta)).strftime("%Y-%m-%d")
        previous_score = fetch_epss_score(cve_id, lookback_date)
        if previous_score is not None:
            break

    for delta in range(1, max_days + 1):
        lookahead_date = (base_date + timedelta(days = delta)).strftime("%Y-%m-%d")
        next_score = fetch_epss_score(cve_id, lookahead_date)
        if next_score is not None:
            break

    if previous_score is not None and next_score is not None:
        return (previous_score + next_score) / 2

    return previous_score or next_score


# -------------------------------- CVSS -------------------------------- #

def fetch_cve_details(cve_id: str, api_key: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if cve_id in cvss_cache:
        return cvss_cache[cve_id]

    attempt: int = 0
    delay_seconds: int = 0

    headers = BASE_HEADERS.copy()
    if api_key:
        headers["apiKey"] = api_key

    while True:
        if delay_seconds:
            time.sleep(delay_seconds)

        try:
            response = requests.get(NVD_URL, params={"cveId": cve_id}, headers = headers, timeout = 15)

            if response.status_code in (403, 429):
                retry_after_header: str = response.headers.get("Retry-After", "")
                retry_after_seconds: int = (
                    int(retry_after_header)
                    if retry_after_header.isdigit()
                    else min((2 ** attempt) * 5, MAX_BACKOFF_SECONDS)
                )
                attempt += 1
                delay_seconds = retry_after_seconds
                continue

            response.raise_for_status()

        except requests.RequestException:
            cvss_cache[cve_id] = None
            return None

        break  

    vulnerabilities = response.json().get("vulnerabilities", [])
    if not vulnerabilities:
        cvss_cache[cve_id] = None
        return None

    cve_item = vulnerabilities[0]["cve"]

    description_text: Optional[str] = next(
        (
            description.get("value")
            for description in cve_item.get("descriptions", [])
            if description.get("lang") == "en"
        ),
        None,
    )

    details: Dict[str, Any] = {column: None for column in APPEND_COLUMNS}
    details["description"] = description_text

    metrics = cve_item.get("metrics", {})

    for namespace, version in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        if namespace in metrics:
            cvss_data = metrics[namespace][0]["cvssData"]
            details.update(
                {
                    "cvss_version": version,
                    "cvss_score": cvss_data.get("baseScore"),
                    "attack_vector": cvss_data.get("attackVector") or cvss_data.get("accessVector"),
                    "attack_complexity": cvss_data.get("attackComplexity") or cvss_data.get("accessComplexity"),
                    "privileges_required": cvss_data.get("privilegesRequired") or cvss_data.get("authentication"),
                    "user_interaction": cvss_data.get("userInteraction"),
                    "scope": cvss_data.get("scope"),
                    "confidentiality_impact": cvss_data.get("confidentialityImpact"),
                    "integrity_impact": cvss_data.get("integrityImpact"),
                    "availability_impact": cvss_data.get("availabilityImpact"),
                }
            )
            break

    cvss_cache[cve_id] = details
    return details


# -------------------------------- Helpers -------------------------------- #

def compute_row_metrics(cve_id: str, date_iso: str, api_key: Optional[str]) -> Dict[str, Any]:
    epss_value = fetch_epss_score(cve_id, date_iso)
    epss_status = "original"

    if epss_value is None:
        epss_value = fetch_epss_fallback(cve_id, date_iso)
        epss_status = "enriched"

    cvss_details = fetch_cve_details(cve_id, api_key = api_key) or {}

    row_metrics: Dict[str, Any] = {column: None for column in APPEND_COLUMNS}
    row_metrics.update({
        "epss_score": epss_value,
        "epss_status": epss_status,
    })

    for field in CVSS_FIELDS:
        row_metrics[field] = cvss_details.get(field)

    row_metrics["usable"] = is_row_usable(row_metrics)
    return row_metrics


def is_row_usable(row_metrics: Dict[str, Any]) -> bool:
    return all(row_metrics.get(field) is not None for field in REQUIRED_FIELDS)


def save_progress(
    source_dataframe: pd.DataFrame,
    metrics_list: List[Dict[str, Any]],
    rows_completed: int,
    output_path: Path,
) -> None:
    partial_dataframe = source_dataframe.iloc[:rows_completed].reset_index(drop = True)
    metrics_dataframe = pd.DataFrame(metrics_list[:rows_completed])
    merged_dataframe = pd.concat([partial_dataframe, metrics_dataframe], axis = 1)
    merged_dataframe.to_csv(output_path, index=False, encoding = "utf-8")
    print(f"Saved {rows_completed} rows → {output_path}")


# -------------------------------- Main Processing API -------------------------------- #

def add_metrics_to_csv(input_csv: Path, output_csv: Path, api_key: Optional[str] = None) -> None:
    """
    Add EPSS and CVSS metrics to *input_csv* and write to *output_csv*.
    If *output_csv* already exists, processing continues
    from the last completed row rather than starting over.
    """

    dataframe = pd.read_csv(input_csv)
    if {"cve", "date"} - set(dataframe.columns):
        raise ValueError("CSV must contain 'cve' and 'date' columns.")

    if output_csv.exists():
        existing_dataframe = pd.read_csv(output_csv)
        processed_rows = existing_dataframe.shape[0]

        if not dataframe["cve"].iloc[:processed_rows].equals(existing_dataframe["cve"]):
            raise ValueError("Output does not align with input; cannot resume.")

        metrics_list: List[Dict[str, Any]] = existing_dataframe[APPEND_COLUMNS].to_dict(orient = "records")
    else:
        processed_rows = 0
        metrics_list = []

    total_rows = len(dataframe)

    for index in tqdm(
        range(processed_rows, total_rows),
        desc="Fetching metrics",
        unit="row",
        total=total_rows,
    ):
        cve_id: str = str(dataframe.at[index, "cve"])
        date_iso: str = pd.to_datetime(dataframe.at[index, "date"]).strftime("%Y-%m-%d")

        metrics = compute_row_metrics(cve_id, date_iso, api_key=api_key)
        metrics_list.append(metrics)

        if (index + 1) % SAVE_PROGRESS_EVERY == 0:
            save_progress(dataframe, metrics_list, index + 1, output_csv)

    save_progress(dataframe, metrics_list, total_rows, output_csv)
    print("Completed all rows.")

# -------------------------------- Addditional helper -------------------------------- #

def fill_missing_epss_scores(
    df: pd.DataFrame,
    *,
    output_csv: Path,
    api_key: Optional[str] = None,
) -> pd.DataFrame:

    working_df = df.copy()

    missing = working_df["epss_score"].isna()
    rows_to_update = working_df[missing]

    if rows_to_update.empty:
        print("All rows already have EPSS scores")
        return working_df

    print(f"Filling missing EPSS scores for {len(rows_to_update)} rows...")

    for count, idx in enumerate(tqdm(rows_to_update.index, desc = "EPSS fetch"), start = 1):
        cve_id = str(working_df.at[idx, "cve"])
        date_iso = pd.to_datetime(working_df.at[idx, "date"]).strftime("%Y-%m-%d")

        epss = fetch_epss_score(cve_id, date_iso)
        epss_status = "original" if epss is not None else "enriched"
        if epss is None:
            epss = fetch_epss_fallback(cve_id, date_iso)

        working_df.at[idx, "epss_score"] = epss
        working_df.at[idx, "epss_status"] = epss_status

        working_df.at[idx, "usable"] = all(
            pd.notna(working_df.at[idx, field]) for field in REQUIRED_FIELDS
        )

        if count % SAVE_PROGRESS_EVERY == 0:
            save_progress(working_df, output_csv, idx + 1)

    working_df.to_csv(output_csv, index = False)
    print(f"Completed --> {output_csv}")

    return working_df

# -------------------------------- Main ──────────--------------------------------───────────────── #

try:
    add_metrics_to_csv(INPUT_CSV, OUTPUT_CSV, API_KEY)
except KeyboardInterrupt:
    print("Interrupt – partial results saved.")
    sys.exit(1)
except Exception as exc:
    print(f"Failed: {exc}", file = sys.stderr)
    sys.exit(1)
