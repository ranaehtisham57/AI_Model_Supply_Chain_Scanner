
import argparse
import os
import sys

from ai_model_scanner.input_handler import validate_repo_ids
from ai_model_scanner.hub_client import HubClient
from ai_model_scanner.cache_store import CacheStore
from ai_model_scanner.metadata_processor import MetadataProcessor
from ai_model_scanner.feature_extractor import FeatureExtractor
from ai_model_scanner.rule_engine import RuleEngine
from ai_model_scanner.risk_scorer import RiskScorer
from ai_model_scanner.report_generator import ReportGenerator


def build_parser():
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="hfscan",
        description="Rule-based Hugging Face model supply-chain scanner."
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan one or more Hugging Face model repositories."
    )

    scan_parser.add_argument(
        "repo_ids",
        nargs="+",
        help="Hugging Face repository IDs."
    )

    scan_parser.add_argument(
        "--format",
        nargs="+",
        choices=["json", "csv"],
        default=["json", "csv"],
        help="Report formats. Default: json csv"
    )

    scan_parser.add_argument(
        "--output-dir",
        default="reports",
        help="Report output directory."
    )

    scan_parser.add_argument(
        "--force-refresh",
        action="store_true",
        help="Ignore cached metadata and fetch fresh data."
    )

    scan_parser.add_argument(
        "--cache-max-age-hours",
        type=float,
        default=24,
        help="Maximum cache age in hours. Default: 24."
    )

    return parser


def scan_repository(
    repo_id,
    hub_client,
    metadata_processor,
    feature_extractor,
    rule_engine,
    risk_scorer,
    report_generator,
    cache_store,
    formats,
    force_refresh=False,
    cache_max_age_hours=24,
    return_details=False
):
    """Run the complete scanning pipeline for one repository."""

    print(f"\n[*] Scanning: {repo_id}")

    # Step 1: Check whether fresh metadata is available locally.
    use_cache = (
        not force_refresh
        and cache_store.is_cache_fresh(
            repo_id,
            max_age_hours=cache_max_age_hours
        )
    )

    if use_cache:
        repository = cache_store.get_repository(repo_id)
        print("[+] Using fresh cached metadata.")

    else:
        print("[*] Fetching metadata from Hugging Face.")

        repository = hub_client.get_repository(repo_id)

        # Store raw metadata for future scans.
        cache_store.save_repository(repository)

        print("[+] Metadata saved to SQLite cache.")

    # Step 2: Clean and standardize metadata.
    processed_repository = metadata_processor.process_repository(
        repository
    )

    # Step 3: Extract security-related features.
    features = feature_extractor.extract_features(
        processed_repository
    )

    # Step 4: Evaluate configured security rules.
    rule_result = rule_engine.evaluate(features)

    # Step 5: Calculate heuristic risk score.
    risk_result = risk_scorer.calculate_risk(rule_result)

    # Step 6: Generate reports.
    generated_reports = report_generator.generate_report(
        processed_repository,
        features,
        rule_result,
        risk_result,
        formats=formats
    )

    print(f"[+] Repository: {repo_id}")
    print(f"[+] Risk score: {risk_result['risk_score']}/100")
    print(f"[+] Risk level: {risk_result['risk_level']}")
    print(f"[+] Findings: {risk_result['total_findings']}")

    for report_format, path in generated_reports.items():
        print(f"[+] {report_format.upper()} report: {path}")

    if return_details:
        return {
            "repository": processed_repository,
            "features": features,
            "rule_result": rule_result,
            "risk_result": risk_result,
            "reports": generated_reports,
            "cache_used": use_cache
        }

    return risk_result


def main(argv=None):
    """CLI entry point."""

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cache_max_age_hours <= 0:
        parser.error("--cache-max-age-hours must be greater than zero.")

    validation = validate_repo_ids(args.repo_ids)

    for entry in validation.invalid_entries:
        print(
            f"[!] Invalid repository ID: {entry['value']} "
            f"({entry['reason']})"
        )

    for duplicate in validation.duplicate_ids:
        print(f"[!] Duplicate repository ID skipped: {duplicate}")

    if not validation.valid_ids:
        print("[!] No valid repository IDs were provided.")
        return 1

    # Initialize pipeline components.
    token = os.getenv("HF_TOKEN")

    hub_client = HubClient(token=token)
    cache_store = CacheStore()
    metadata_processor = MetadataProcessor()
    feature_extractor = FeatureExtractor()
    rule_engine = RuleEngine()
    risk_scorer = RiskScorer()

    report_generator = ReportGenerator(
        output_dir=args.output_dir
    )

    successful_scans = 0
    failed_scans = 0

    for repo_id in validation.valid_ids:

        try:
            scan_repository(
                repo_id=repo_id,
                hub_client=hub_client,
                metadata_processor=metadata_processor,
                feature_extractor=feature_extractor,
                rule_engine=rule_engine,
                risk_scorer=risk_scorer,
                report_generator=report_generator,
                cache_store=cache_store,
                formats=args.format,
                force_refresh=args.force_refresh,
                cache_max_age_hours=args.cache_max_age_hours
            )

            successful_scans += 1

        except Exception as error:
            failed_scans += 1

            try:
                cache_store.record_failure(repo_id, error)
            except Exception as cache_error:
                print(
                    f"[!] Could not record failure in cache: {cache_error}",
                    file=sys.stderr
                )

            print(
                f"[!] Scan failed for {repo_id}: {error}",
                file=sys.stderr
            )

    print("\n========== SCAN SUMMARY ==========")
    print(f"Successful scans: {successful_scans}")
    print(f"Failed scans: {failed_scans}")
    print(f"Invalid entries: {len(validation.invalid_entries)}")
    print(f"Duplicates skipped: {len(validation.duplicate_ids)}")
    print(f"Cached repositories: {cache_store.get_repository_count()}")

    return 1 if (
        failed_scans > 0 or validation.invalid_entries
    ) else 0


if __name__ == "__main__":
    sys.exit(main())
