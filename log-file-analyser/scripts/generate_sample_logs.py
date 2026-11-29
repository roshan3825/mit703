"""Generate synthetic Apache Combined Log Format data for testing.

All client addresses come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which are reserved for
examples and never belong to real people. No real log data is needed.

Usage:
    python scripts/generate_sample_logs.py --lines 5000 --out sample_logs/access.log
    python scripts/generate_sample_logs.py --lines 1000000 --out big.log.gz
"""

from __future__ import annotations

import argparse
import gzip
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

NORMAL_PATHS = ["/", "/index.html", "/about", "/contact", "/products", "/products/42",
                "/blog", "/blog/post-1", "/search?q=shoes", "/static/app.css",
                "/static/app.js", "/images/logo.png", "/login", "/api/items"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) Safari/605.1.15",
          "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Mobile/15E148",
          "curl/8.5.0"]
PROBE_PATHS = ["/.env", "/wp-admin/", "/wp-login.php", "/phpmyadmin/", "/.git/config", "/backup.zip"]
MALFORMED = [
    "this is not a log line",
    '203.0.113.9 - - [32/Foo/2026:99:99:99 +1100] "GET / HTTP/1.1" 200 12 "-" "x"'
    '999.1.1.1 - - [01/Oct/2026:10:00:00 +1100] "GET / HTTP/1.1" 200 12 "-" "x"',
    '198.51.100.7 - - [01/Oct/2026:10:00:00 +1100] "GET / HTTP/1.1" 200',
    "",
]


def doc_ip(rng: random.Random) -> str:
    prefix = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return f"{prefix}.{rng.randint(1, 254)}"


def line(ip: str, ts: datetime, method: str, path: str, status: int, size: int, agent: str) -> str:
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def generate(count: int, seed: int, start: datetime) -> list[str]:
    """Return ``count`` lines of normal traffic with a few attacks mixed in."""
    # Fixed seed = same file every time. Not used for security, so a
    # non-cryptographic generator is correct here.
    rng = random.Random(seed)  # noqa: S311  # nosec B311
    clients = [doc_ip(rng) for _ in range(300)]
    lines: list[str] = []
    ts = start
    for _ in range(count):
        ts += timedelta(seconds=rng.expovariate(1 / 2.5))
        path = rng.choice(NORMAL_PATHS)
        status = rng.choices([200, 304, 404, 500], weights=[88, 6, 5, 1])[0]
        method = "POST" if path == "/login" else "GET"
        lines.append(line(rng.choice(clients), ts, method, path, status,
                          rng.randint(200, 50_000), rng.choice(AGENTS)))

    # Brute force: one client fails login 25 times in about two minutes.
    attack_start = start + timedelta(hours=2)
    for i in range(25):
        lines.append(line("203.0.113.66", attack_start + timedelta(seconds=5 * i),
                          "POST", "/login", 401, 320, "python-requests/2.32"))
    # Scanner probing for exposed files.
    for i, probe in enumerate(PROBE_PATHS):
        lines.append(line("198.51.100.23", attack_start + timedelta(minutes=30, seconds=i),
                          "GET", probe, 404, 150, "zgrab/0.x"))
    # Flood: 200 requests in about 40 seconds.
    for i in range(200):
        lines.append(line("192.0.2.200", attack_start + timedelta(hours=1, seconds=i * 0.2),
                          "GET", "/", 200, 512, "flood-bot"))
    # An XSS attempt in the URL: it must be escaped, not run, in the HTML report.
    lines.append(line("192.0.2.77", attack_start, "GET", "/<script>alert(1)</script>",
                      404, 100, "<script>alert(1)</script>"))
    # CSV-injection attempt in the path.
    lines.append(line("192.0.2.78", attack_start, "GET", "/=HYPERLINK(1)", 404, 100, "x"))

    lines.sort(key=lambda text: datetime.strptime(text.split("[", 1)[1].split("]", 1)[0],
                                                  "%d/%b/%Y:%H:%M:%S %z"))
    for bad in MALFORMED:
        lines.insert(rng.randint(0, len(lines)), bad)
    return lines


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lines", type=int, default=5000, help="normal lines to generate")
    parser.add_argument("--seed", type=int, default=703, help="random seed")
    parser.add_argument("--out", type=Path, default=Path("sample_logs/access_sample.log"))
    args = parser.parse_args()
    if args.lines < 1:
        parser.error("--lines must be at least 1")

    start = datetime(2026, 10, 1, 8, 0, tzinfo=timezone(timedelta(hours=11)))
    text = "\n".join(generate(args.lines, args.seed, start)) + "\n"
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.out.suffix == ".gz":
        with gzip.open(args.out, "wt", encoding="utf-8") as handle:
            handle.write(text)
    else:
        args.out.write_text(text, encoding="utf-8")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
