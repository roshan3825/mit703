"""Command-line entry point: wires the modules together.

Data flow::

    files -> LogParser -> date filter -> PrivacyFilter -> TrafficAnalyser
                                                      \\-> SuspiciousActivityDetector
                                         -> ReportWriter (CSV + HTML)
"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from loganalyser import __version__
from loganalyser.analyser import TrafficAnalyser
from loganalyser.config import load_config
from loganalyser.detector import SuspiciousActivityDetector
from loganalyser.exceptions import LogAnalyserError
from loganalyser.models import RejectedLine
from loganalyser.parser import LogParser
from loganalyser.privacy import PrivacyFilter, Pseudonymiser
from loganalyser.reporter import ReportWriter, RunInfo

logger = logging.getLogger("loganalyser")

EXIT_OK = 0
EXIT_ERROR = 1
MAX_REJECTED_KEPT = 10_000  # stop listing rejected lines after this many


def parse_date(value: str) -> datetime:
    """Parse an ISO date/time for --since/--until; naive values are UTC."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid date {value!r}; use YYYY-MM-DD or YYYY-MM-DDTHH:MM"
        ) from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def build_arg_parser() -> argparse.ArgumentParser:
    """Define the command-line options."""
    parser = argparse.ArgumentParser(
        prog="loganalyser",
        description="Summarise Apache/Nginx access logs and flag suspicious activity.",
    )
    parser.add_argument("logs", nargs="+", type=Path,
                        help="one or more access log files (.log or .gz)")
    parser.add_argument("-c", "--config", type=Path,
                        help="YAML rules file (default: built-in rules)")
    parser.add_argument("-o", "--out", type=Path, default=Path("reports"),
                        help="output folder (default: reports)")
    parser.add_argument("--since", type=parse_date, help="only include requests from this time")
    parser.add_argument("--until", type=parse_date, help="only include requests before this time")
    parser.add_argument("--no-pseudonymise", action="store_true",
                        help="show raw IP addresses in outputs (not recommended)")
    parser.add_argument("--keep-query", action="store_true",
                        help="keep query strings in URLs (may contain personal data)")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        help="console logging level (default: INFO)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def configure_logging(level: str, log_file: Path) -> None:
    """Log to the console at ``level`` and to a file at DEBUG."""
    root = logging.getLogger("loganalyser")
    root.setLevel(logging.DEBUG)
    root.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(level)
    console.setFormatter(formatter)
    root.addHandler(console)

    log_file.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)


def run(args: argparse.Namespace) -> int:
    """Run the full pipeline. Returns a process exit code."""
    config = load_config(args.config)
    parser = LogParser()
    privacy = PrivacyFilter(Pseudonymiser(enabled=not args.no_pseudonymise),
                            keep_query=args.keep_query)
    analyser = TrafficAnalyser()
    detector = SuspiciousActivityDetector(config.rules)
    rejected: list[RejectedLine] = []

    if args.no_pseudonymise:
        logger.warning("Pseudonymisation is OFF: outputs will contain raw IP addresses")

    def keep_rejected(line: RejectedLine) -> None:
        if len(rejected) < MAX_REJECTED_KEPT:
            rejected.append(line)

    skipped_by_date = 0
    for path in args.logs:
        for record in parser.parse_file(path, on_reject=keep_rejected):
            if (args.since and record.timestamp < args.since) or (
                args.until and record.timestamp >= args.until
            ):
                skipped_by_date += 1
                continue
            safe_record = privacy.apply(record)
            analyser.add(safe_record)
            detector.inspect(safe_record)

    if skipped_by_date:
        logger.info("%d records were outside the --since/--until range", skipped_by_date)
    if parser.lines_parsed == 0:
        logger.warning("No valid log records were found in the input")

    run_info = RunInfo(
        input_files=[p.name for p in args.logs],
        lines_read=parser.lines_read,
        lines_parsed=parser.lines_parsed,
        lines_rejected=parser.lines_rejected,
        reject_reasons=dict(parser.reject_reasons.most_common()),
        ips_pseudonymised=not args.no_pseudonymise,
        query_strings_removed=not args.keep_query,
        error_rate_warning_percent=config.error_rate_warning_percent,
    )
    alerts = detector.alerts()
    ReportWriter(args.out, top_n=config.top_n).write_all(analyser, alerts, rejected, run_info)

    logger.info(
        "Done: %d lines read, %d parsed, %d rejected; error rate %.2f%%; %d alert(s). Output in %s",
        parser.lines_read, parser.lines_parsed, parser.lines_rejected,
        analyser.error_rate, len(alerts), args.out,
    )
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, set up logging and run; map errors to exit codes."""
    load_dotenv()  # reads LOGANALYSER_SALT from .env if present
    args = build_arg_parser().parse_args(argv)
    configure_logging(args.log_level, args.out / "loganalyser.log")
    try:
        return run(args)
    except LogAnalyserError as exc:
        logger.error("%s", exc)
    except (ValueError, OSError) as exc:
        logger.error("%s: %s", type(exc).__name__, exc)
    return EXIT_ERROR
