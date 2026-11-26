"""Write the analysis results as CSV files and a self-contained HTML report."""

from __future__ import annotations

import base64
import csv
import io
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from loganalyser.analyser import HourlyBucket, TrafficAnalyser
from loganalyser.detector import Alert
from loganalyser.models import RejectedLine

logger = logging.getLogger(__name__)

# Cells starting with these characters are treated as formulas by Excel and
# LibreOffice (OWASP CSV Injection).
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "＝", "＋", "－", "＠")


def safe_cell(value: Any) -> Any:
    """Neutralise a CSV cell that a spreadsheet would run as a formula."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


@dataclass
class RunInfo:
    """Facts about the run shown at the top of the HTML report."""

    input_files: list[str]
    lines_read: int
    lines_parsed: int
    lines_rejected: int
    reject_reasons: dict[str, int]
    ips_pseudonymised: bool
    query_strings_removed: bool
    error_rate_warning_percent: float
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    )


class ReportWriter:
    """Create CSV and HTML outputs in one output directory."""

    def __init__(self, out_dir: Path, top_n: int = 10) -> None:
        if out_dir.exists() and not out_dir.is_dir():
            raise NotADirectoryError(f"Output path is not a directory: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)
        self.out_dir = out_dir
        self.top_n = top_n
        self._env = Environment(
            loader=PackageLoader("loganalyser", "templates"),
            autoescape=select_autoescape(["html"]),
        )

    def write_csv(self, name: str, header: Sequence[str], rows: Iterable[Sequence[Any]]) -> Path:
        """Write one CSV file with every cell made formula-safe."""
        path = self.out_dir / name
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            for row in rows:
                writer.writerow([safe_cell(cell) for cell in row])
        logger.debug("Wrote %s", path.name)
        return path

    def write_all(
        self,
        analyser: TrafficAnalyser,
        alerts: list[Alert],
        rejected: list[RejectedLine],
        run: RunInfo,
    ) -> list[Path]:
        """Write every CSV summary and the HTML report; return their paths."""
        n = self.top_n
        total = analyser.total_requests or 1
        written = [
            self.write_csv("summary.csv", ["metric", "value"], analyser.summary().items()),
            self.write_csv(
                "status_codes.csv",
                ["status", "count", "percent"],
                (
                    (status, count, round(100 * count / total, 2))
                    for status, count in sorted(analyser.status_counts.items())
                ),
            ),
            self.write_csv(
                "hourly_traffic.csv",
                ["hour", "requests", "errors"],
                ((b.hour, b.requests, b.errors) for b in analyser.hourly_traffic()),
            ),
            self.write_csv("top_clients.csv", ["client", "requests"], analyser.top_ips(n)),
            self.write_csv("top_paths.csv", ["path", "requests"], analyser.top_paths(n)),
            self.write_csv(
                "suspicious_activity.csv",
                ["rule", "client", "first_seen", "last_seen", "count", "detail", "example_paths"],
                (
                    (a.rule, a.ip, a.first_seen.isoformat(), a.last_seen.isoformat(),
                     a.count, a.detail, " ".join(a.example_paths))
                    for a in alerts
                ),
            ),
            self.write_csv(
                "rejected_records.csv",
                ["file", "line", "reason"],
                ((r.file_name, r.line_number, r.reason) for r in rejected),
            ),
        ]
        written.append(self.write_html(analyser, alerts, run))
        return written

    def write_html(self, analyser: TrafficAnalyser, alerts: list[Alert], run: RunInfo) -> Path:
        """Render the HTML report. All values are HTML-escaped by Jinja2."""
        template = self._env.get_template("report.html")
        html = template.render(
            run=run,
            summary=analyser.summary(),
            status_counts=sorted(analyser.status_counts.items()),
            total=analyser.total_requests,
            top_ips=analyser.top_ips(self.top_n),
            top_paths=analyser.top_paths(self.top_n),
            top_error_paths=analyser.top_error_paths(self.top_n),
            alerts=alerts,
            chart=render_hourly_chart(analyser.hourly_traffic()),
            high_error_rate=analyser.error_rate > run.error_rate_warning_percent,
        )
        path = self.out_dir / "report.html"
        path.write_text(html, encoding="utf-8")
        logger.info("HTML report written to %s", path)
        return path


def render_hourly_chart(buckets: list[HourlyBucket]) -> str | None:
    """Return a base64 PNG of requests and errors per hour, or None.

    The chart is embedded in the HTML as a data URI so the report is a
    single file. If matplotlib is missing the report is still produced.
    """
    if not buckets:
        return None
    try:
        import matplotlib

        matplotlib.use("Agg")  # no display needed
        import matplotlib.pyplot as plt
    except ImportError:
        logger.warning("matplotlib is not installed; HTML report will have no chart")
        return None

    labels = [b.hour[5:16] for b in buckets]  # "MM-DD HH:00"
    positions = range(len(buckets))
    fig, ax = plt.subplots(figsize=(10, 3.6), dpi=110)
    ax.bar(positions, [b.requests for b in buckets], color="#3b6ea5", label="Requests")
    ax.bar(positions, [b.errors for b in buckets], color="#c8553d", label="Errors (4xx/5xx)")
    step = max(1, len(buckets) // 12)
    ax.set_xticks(list(positions)[::step])
    ax.set_xticklabels(labels[::step], rotation=30, ha="right", fontsize=8)
    ax.set_ylabel("Requests per hour")
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()

    buffer = io.BytesIO()
    fig.savefig(buffer, format="png")
    plt.close(fig)
    return base64.b64encode(buffer.getvalue()).decode("ascii")
