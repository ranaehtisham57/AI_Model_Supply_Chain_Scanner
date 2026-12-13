
import os
from pathlib import Path
import json
import streamlit as st

from ai_model_scanner.input_handler import validate_repo_ids
from ai_model_scanner.hub_client import HubClient
from ai_model_scanner.cache_store import CacheStore
from ai_model_scanner.metadata_processor import MetadataProcessor
from ai_model_scanner.feature_extractor import FeatureExtractor
from ai_model_scanner.rule_engine import RuleEngine
from ai_model_scanner.risk_scorer import RiskScorer
from ai_model_scanner.report_generator import ReportGenerator
from ai_model_scanner.cli import scan_repository


st.set_page_config(
    page_title="ModelGuard | AI Model Security Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# --------------------------------------------------
# INITIALIZATION
# --------------------------------------------------

def initialize_scanner():
    """Initialize the existing scanner components."""

    return {
        "hub_client": HubClient(token=os.getenv("HF_TOKEN")),
        "cache_store": CacheStore(),
        "metadata_processor": MetadataProcessor(),
        "feature_extractor": FeatureExtractor(),
        "rule_engine": RuleEngine(),
        "risk_scorer": RiskScorer(),
        "report_generator": ReportGenerator(output_dir="reports")
    }


# --------------------------------------------------
# RESULT DISPLAY
# --------------------------------------------------

def display_scan_result(result):
    """Display a structured security assessment."""

    risk = result["risk_result"]

    st.divider()
    st.subheader("Security Assessment")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Risk Score",
        f'{risk["risk_score"]}/100'
    )

    col2.metric(
        "Risk Level",
        risk["risk_level"].upper()
    )

    col3.metric(
        "Total Findings",
        risk["total_findings"]
    )

    st.caption(
        "The risk score is a heuristic assessment, not a probability "
        "or proof that a repository is malicious."
    )

    findings = result["rule_result"].get("findings", [])

    st.subheader("Security Findings")

    if findings:
        st.dataframe(
            findings,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.success("No findings were reported by the configured rules.")

    with st.expander("Repository Metadata"):
        st.json(result["repository"])

    with st.expander("Extracted Security Features"):
        st.json(result["features"])

    with st.expander("Rule Evaluation"):
        st.json(result["rule_result"])

    st.subheader("Generated Reports")

    for report_format, report_path in result["reports"].items():

        path = Path(report_path)

        if path.exists():

            with open(path, "rb") as report_file:

                st.download_button(
                    label=f"Download {report_format.upper()} Report",
                    data=report_file.read(),
                    file_name=path.name,
                    mime=(
                        "application/json"
                        if report_format == "json"
                        else "text/csv"
                    ),
                    key=f"download_{report_format}"
                )

        else:
            st.warning(f"Report file not found: {path}")


# --------------------------------------------------
# SCAN HISTORY PAGE
# --------------------------------------------------

def display_scan_history():
    """Display persistent historical security assessments."""

    st.header("Scan History")

    cache = CacheStore()

    total_scans = cache.get_scan_count()
    successful_scans = cache.get_scan_count("success")
    failed_scans = cache.get_scan_count("failed")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Scans", total_scans)
    col2.metric("Successful Scans", successful_scans)
    col3.metric("Failed Scans", failed_scans)

    st.divider()

    history = cache.get_scan_history()

    if not history:
        st.info(
            "No scan history available yet. "
            "Start your first security scan to create a history record."
        )
        return

    st.subheader("Previous Assessments")

    history_rows = []

    for scan in history:

        history_rows.append({
            "Scan ID": scan["id"],
            "Repository": scan["repo_id"],
            "Scanned At": scan["scanned_at"],
            "Risk Score": (
                f'{scan["risk_score"]}/100'
                if scan["risk_score"] is not None
                else "N/A"
            ),
            "Risk Level": (
                scan["risk_level"].upper()
                if scan["risk_level"]
                else "N/A"
            ),
            "Findings": (
                scan["total_findings"]
                if scan["total_findings"] is not None
                else "N/A"
            ),
            "Status": scan["scan_status"].upper()
        })

    st.dataframe(
        history_rows,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Inspect Historical Assessment")

    scan_options = {
        scan["id"]: (
            f'#{scan["id"]} | {scan["repo_id"]} | '
            f'{scan["scanned_at"]} | {scan["scan_status"].upper()}'
        )
        for scan in history
    }

    selected_scan_id = st.selectbox(
        "Select a previous scan",
        options=list(scan_options.keys()),
        format_func=lambda scan_id: scan_options[scan_id]
    )

    if selected_scan_id is not None:

        selected_scan = cache.get_scan_by_id(selected_scan_id)

        if selected_scan is None:
            st.error("Historical scan could not be found.")
            return

        st.subheader(
            f'Assessment: {selected_scan["repo_id"]}'
        )

        st.caption(
            f'Scan ID: {selected_scan["id"]} | '
            f'Scanned at: {selected_scan["scanned_at"]}'
        )

        if selected_scan["scan_status"] == "success":

            st.success("Historical assessment loaded successfully.")

            result = selected_scan["result"]

            display_scan_result(result)

        else:

            st.error("This scan failed.")

            st.json(selected_scan["result"])


# --------------------------------------------------
# REPORTS PAGE
# --------------------------------------------------

def display_reports():
    """Browse, filter, preview, and download generated reports."""

    st.header("Security Reports")

    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    report_files = (
        list(reports_dir.glob("*.json"))
        + list(reports_dir.glob("*.csv"))
    )

    report_records = []

    for path in report_files:

        report_format = path.suffix.lower().replace(".", "")

        record = {
            "path": path,
            "filename": path.name,
            "format": report_format.upper(),
            "repository": "Unknown",
            "generated_at": "Unknown",
            "risk_score": "N/A",
            "risk_level": "N/A",
            "error": None
        }

        try:

            if report_format == "json":

                with path.open("r", encoding="utf-8") as file:
                    report = json.load(file)

                repository = report.get("repository", {})
                risk = report.get("risk_assessment", {})

                record["repository"] = repository.get(
                    "repo_id", "Unknown"
                )

                record["generated_at"] = report.get(
                    "generated_at", "Unknown"
                )

                record["risk_score"] = risk.get(
                    "risk_score", "N/A"
                )

                record["risk_level"] = risk.get(
                    "risk_level", "N/A"
                )

            elif report_format == "csv":

                import csv

                with path.open(
                    "r",
                    encoding="utf-8-sig",
                    newline=""
                ) as file:

                    rows = list(csv.DictReader(file))

                if rows:
                    row = rows[0]

                    record["repository"] = row.get(
                        "repo_id", "Unknown"
                    )

                    record["generated_at"] = row.get(
                        "generated_at", "Unknown"
                    )

                    record["risk_score"] = row.get(
                        "risk_score", "N/A"
                    )

                    record["risk_level"] = row.get(
                        "risk_level", "N/A"
                    )

        except (OSError, ValueError, KeyError, TypeError) as error:

            record["error"] = str(error)

        try:
            record["modified"] = path.stat().st_mtime
        except OSError:
            record["modified"] = 0

        report_records.append(record)

    # Report statistics

    total_reports = len(report_records)

    json_count = sum(
        record["format"] == "JSON"
        for record in report_records
    )

    csv_count = sum(
        record["format"] == "CSV"
        for record in report_records
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Reports", total_reports)
    col2.metric("JSON Reports", json_count)
    col3.metric("CSV Reports", csv_count)

    st.divider()

    if not report_records:
        st.info(
            "No reports available yet. "
            "Run a repository scan to generate your first reports."
        )
        return

    # Search and filter

    st.subheader("Browse Reports")

    col1, col2 = st.columns(2)

    with col1:
        search_query = st.text_input(
            "Search repository",
            placeholder="Enter repository ID..."
        )

    with col2:
        selected_format = st.selectbox(
            "Filter by format",
            ["All", "JSON", "CSV"]
        )

    filtered_records = []

    for record in report_records:

        if (
            search_query.strip().lower()
            not in record["repository"].lower()
        ):
            continue

        if (
            selected_format != "All"
            and record["format"] != selected_format
        ):
            continue

        filtered_records.append(record)

    filtered_records.sort(
        key=lambda record: record["modified"],
        reverse=True
    )

    st.caption(
        f"Showing {len(filtered_records)} of {total_reports} reports."
    )

    if not filtered_records:
        st.warning("No reports match your search or selected filter.")
        return

    # Report table

    report_rows = []

    for record in filtered_records:

        report_rows.append({
            "Repository": record["repository"],
            "Format": record["format"],
            "Generated At": record["generated_at"],
            "Risk Score": record["risk_score"],
            "Risk Level": record["risk_level"],
            "Filename": record["filename"]
        })

    st.dataframe(
        report_rows,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    # Preview and download

    st.subheader("Inspect and Download Report")

    report_options = {
        record["filename"]: record
        for record in filtered_records
    }

    selected_filename = st.selectbox(
        "Select a report",
        options=list(report_options.keys())
    )

    selected_record = report_options[selected_filename]
    selected_path = selected_record["path"]

    st.write(f"**Repository:** {selected_record['repository']}")
    st.write(f"**Format:** {selected_record['format']}")

    if selected_record["error"]:
        st.error(
            f"Report could not be parsed: {selected_record['error']}"
        )

    if not selected_path.is_file():
        st.error("The selected report file no longer exists.")
        return

    try:

        report_bytes = selected_path.read_bytes()

        mime_type = (
            "application/json"
            if selected_record["format"] == "JSON"
            else "text/csv"
        )

        st.download_button(
            label="⬇️ Download Selected Report",
            data=report_bytes,
            file_name=selected_path.name,
            mime=mime_type,
            key="download_selected_report"
        )

        # Preview JSON

        if selected_record["format"] == "JSON":

            try:

                report_data = json.loads(
                    report_bytes.decode("utf-8")
                )

                with st.expander(
                    "JSON Report Preview",
                    expanded=True
                ):
                    st.json(report_data)

            except (UnicodeDecodeError, json.JSONDecodeError):
                st.error("This JSON report is invalid or unreadable.")

        # Preview CSV

        elif selected_record["format"] == "CSV":

            import pandas as pd
            from io import BytesIO

            try:

                dataframe = pd.read_csv(
                    BytesIO(report_bytes),
                    encoding="utf-8-sig"
                )

                with st.expander(
                    "CSV Report Preview",
                    expanded=True
                ):
                    st.dataframe(
                        dataframe,
                        use_container_width=True,
                        hide_index=True
                    )

            except Exception as error:
                st.error(f"Could not preview CSV: {error}")

    except OSError as error:

        st.error(f"Could not read report file: {error}")


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

with st.sidebar:

    st.title("🛡️ ModelGuard")

    st.caption("AI Model Supply Chain Security")

    st.divider()

    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "New Scan",
            "Scan History",
            "Reports"
        ]
    )

    st.divider()

    st.caption("Rule-Based Security Scanner")
    st.caption("Powered by Hugging Face")


# --------------------------------------------------
# MAIN INTERFACE
# --------------------------------------------------

st.title("🛡️ ModelGuard")

st.subheader("AI Model Supply Chain Security Scanner")

st.write(
    "Analyze public Hugging Face model repositories "
    "for potential supply-chain security risks."
)


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

if page == "Dashboard":

    st.header("Security Dashboard")

    cache = CacheStore()

    # Retrieve persistent scan history.
    history = cache.get_scan_history()

    # Keep the latest successful assessment for each repository.
    latest_by_repo = {}

    for scan in history:

        if scan["scan_status"] != "success":
            continue

        repo_id = scan["repo_id"]

        existing = latest_by_repo.get(repo_id)

        if (
            existing is None
            or scan["scanned_at"] > existing["scanned_at"]
        ):
            latest_by_repo[repo_id] = scan

    # Calculate dashboard statistics.
    repositories_scanned = len(latest_by_repo)

    high_risk_models = sum(
        scan["risk_level"] in {"high", "critical"}
        for scan in latest_by_repo.values()
    )

    total_findings = sum(
        scan["total_findings"] or 0
        for scan in latest_by_repo.values()
    )

    failed_scans = cache.get_scan_count("failed")

    # Display metrics.
    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Repositories Scanned",
        repositories_scanned
    )

    col2.metric(
        "High-Risk Models",
        high_risk_models
    )

    col3.metric(
        "Total Findings",
        total_findings
    )

    col4.metric(
        "Failed Scans",
        failed_scans
    )

    st.caption(
        "Statistics use the latest successful assessment for each "
        "repository. High-risk models include High and Critical levels."
    )

    st.divider()

    # Recent activity.
    st.subheader("Recent Scan Activity")

    recent_scans = sorted(
        history,
        key=lambda scan: scan["scanned_at"],
        reverse=True
    )[:5]

    if recent_scans:

        recent_rows = []

        for scan in recent_scans:

            recent_rows.append({
                "Scan ID": scan["id"],
                "Repository": scan["repo_id"],
                "Scanned At": scan["scanned_at"],
                "Risk Score": (
                    f'{scan["risk_score"]}/100'
                    if scan["risk_score"] is not None
                    else "N/A"
                ),
                "Risk Level": (
                    scan["risk_level"].upper()
                    if scan["risk_level"]
                    else "N/A"
                ),
                "Status": scan["scan_status"].upper()
            })

        st.dataframe(
            recent_rows,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info(
            "No scan activity yet. Start your first security scan "
            "to populate your dashboard."
        )



# --------------------------------------------------
# NEW SCAN
# --------------------------------------------------

elif page == "New Scan":

    st.header("Scan a Hugging Face Repository")

    st.write(
        "Enter a public Hugging Face model repository ID."
    )

    repo_id = st.text_input(
        "Repository ID",
        placeholder="google-bert/bert-base-uncased"
    )

    force_refresh = st.checkbox(
        "Force refresh metadata",
        value=False,
        help="Ignore fresh cached metadata and fetch from Hugging Face."
    )

    scan_clicked = st.button(
        "🚀 Start Security Scan",
        type="primary",
        disabled=not repo_id.strip()
    )

    if scan_clicked:

        validation = validate_repo_ids([repo_id.strip()])

        if not validation.valid_ids:

            reason = (
                validation.invalid_entries[0]["reason"]
                if validation.invalid_entries
                else "Invalid repository ID."
            )

            st.error(f"Invalid repository ID: {reason}")

        else:

            valid_repo_id = validation.valid_ids[0]

            components = initialize_scanner()

            try:

                with st.spinner(
                    f"Scanning {valid_repo_id}..."
                ):

                    result = scan_repository(
                        repo_id=valid_repo_id,
                        hub_client=components["hub_client"],
                        metadata_processor=components["metadata_processor"],
                        feature_extractor=components["feature_extractor"],
                        rule_engine=components["rule_engine"],
                        risk_scorer=components["risk_scorer"],
                        report_generator=components["report_generator"],
                        cache_store=components["cache_store"],
                        formats=["json", "csv"],
                        force_refresh=force_refresh,
                        cache_max_age_hours=24,
                        return_details=True
                    )

                st.session_state["last_scan"] = result
                st.session_state["last_scan_repo"] = valid_repo_id

                # Persist the completed assessment.
                try:

                    scan_id = components["cache_store"].save_scan(
                        valid_repo_id,
                        result
                    )

                    st.session_state["last_scan_id"] = scan_id

                    st.success(
                        f"Scan completed successfully! "
                        f"History ID: {scan_id}"
                    )

                except Exception as history_error:

                    st.warning(
                        "Scan completed, but its history could not "
                        f"be saved: {history_error}"
                    )

            except Exception as error:

                # Preserve the existing collection failure record.
                try:

                    components["cache_store"].record_failure(
                        valid_repo_id,
                        error
                    )

                except Exception:
                    pass

                # Also save the failed scan in scan history.
                try:

                    components["cache_store"].record_scan_failure(
                        valid_repo_id,
                        error
                    )

                except Exception as history_error:

                    st.warning(
                        "Failed scan could not be saved to history: "
                        f"{history_error}"
                    )

                st.error(f"Scan failed: {error}")

    if "last_scan" in st.session_state:

        st.divider()

        st.subheader(
            f'Latest Results: {st.session_state["last_scan_repo"]}'
        )

        display_scan_result(st.session_state["last_scan"])


# --------------------------------------------------
# SCAN HISTORY
# --------------------------------------------------

elif page == "Scan History":

    display_scan_history()


# --------------------------------------------------
# REPORTS
# --------------------------------------------------

elif page == "Reports":
    display_reports()