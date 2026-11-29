# Log File Analyser

A command-line tool that reads Apache/Nginx access logs and produces CSV and HTML summaries of error rates, traffic patterns and suspicious activity. It handles malformed lines without crashing and pseudonymises IP addresses by default.

MIT703 Applied Programming Project, Option A. Author: Roshan Pun.

## Features

- Reads one or more logs in Common or Combined Log Format, plain or `.gz`, streamed line by line so large files use little memory.
- Rejects malformed, truncated, oversized or invalid lines (bad IP, date or status) and records each one's file, line number and reason.
- Reports total requests, error rate (4xx + 5xx), server-error rate, requests per hour, peak hour, status codes, top clients, top paths and paths causing the most errors.
- Detects three configurable kinds of suspicious activity:
  - **failed_login**: many 401/403 responses to one client in a time window (password guessing).
  - **request_rate**: too many requests from one client in a time window (bot or flood).
  - **sensitive_path**: requests for paths such as `/.env` or `/wp-admin` (vulnerability scanning).
- Privacy by default: IPs are replaced with HMAC-SHA256 tokens and query strings are removed before any counting or output.
- Secure output: HTML is auto-escaped by Jinja2, and CSV cells that a spreadsheet would run as formulas are neutralised.

## Project structure

```
log-file-analyser/
├── loganalyser/
│   ├── cli.py          # argparse entry point, logging set-up, runs the pipeline
│   ├── config.py       # loads and validates YAML rules (AppConfig, DetectionRules)
│   ├── parser.py       # LogParser class: regex parsing, .gz support, rejects bad lines
│   ├── models.py       # LogRecord and RejectedLine dataclasses
│   ├── privacy.py      # Pseudonymiser and PrivacyFilter classes
│   ├── analyser.py     # TrafficAnalyser class: counters and top-N lists
│   ├── detector.py     # SuspiciousActivityDetector with sliding windows
│   ├── reporter.py     # ReportWriter class: CSV and HTML output
│   ├── exceptions.py   # ConfigError, InputFileError
│   └── templates/report.html
├── config/rules.yaml           # detection thresholds (edit to tune)
├── scripts/generate_sample_logs.py   # synthetic test data
├── sample_logs/access_sample.log     # 5,237 synthetic lines incl. attacks and bad lines
├── docs/sample_output/         # output of the example run below
├── tests/                      # pytest suite (78 tests)
├── requirements.txt
├── .env.example
└── pyproject.toml              # ruff and pytest settings
```

## Installation

Requires Python 3.10 or later.

```bash
git clone https://github.com/roshan3825/mit703.git
cd mit703/log-file-analyser
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Set the pseudonymisation key (recommended, so tokens stay the same between runs):

```bash
cp .env.example .env             # Windows: copy .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
# paste the printed value after LOGANALYSER_SALT= in .env
```

If `LOGANALYSER_SALT` is not set the tool still runs, using a random key and logging a warning.

## Usage

```bash
python -m loganalyser LOG [LOG ...] [options]
```

| Option | Meaning |
| --- | --- |
| `-c, --config FILE` | YAML rules file (default: built-in rules) |
| `-o, --out DIR` | output folder (default: `reports`) |
| `--since DATE` / `--until DATE` | only include requests in this range (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM`; UTC if no offset) |
| `--no-pseudonymise` | show raw IPs (not recommended) |
| `--keep-query` | keep query strings in URLs |
| `--log-level LEVEL` | console logging: DEBUG, INFO, WARNING, ERROR |

Examples:

```bash
# Analyse the bundled sample
python -m loganalyser sample_logs/access_sample.log -c config/rules.yaml -o reports

# Several files, including a rotated gzip file, for one week
python -m loganalyser access.log access.log.1 access.log.2.gz -o reports \
    --since 2026-10-01 --until 2026-10-08

# Make a larger synthetic file for testing
python scripts/generate_sample_logs.py --lines 100000 --out big.log.gz
```

Exit code is 0 on success, 1 on a missing file or invalid configuration, and 2 on invalid command-line arguments.

## Configuration

`config/rules.yaml` controls detection. Every key is optional and unknown keys are rejected so typos are caught.

```yaml
top_n: 10
error_rate_warning_percent: 5
detection:
  failed_login:   {threshold: 10, window_seconds: 300, statuses: [401, 403]}
  request_rate:   {threshold: 120, window_seconds: 60}
  sensitive_paths: [/wp-admin, /wp-login.php, /.env, /.git, /phpmyadmin, /admin, /server-status]
```

## Sample output

Console:

```
INFO    loganalyser.config: Loaded detection rules from rules.yaml
INFO    loganalyser.parser: Reading access_sample.log
INFO    loganalyser.detector: Alert raised: failed_login for ip-083182e00cde
INFO    loganalyser.detector: Alert raised: sensitive_path for ip-364bcf9ec5dd
INFO    loganalyser.detector: Alert raised: request_rate for ip-53d7f1691ac1
INFO    loganalyser: Done: 5237 lines read, 5232 parsed, 5 rejected; error rate 6.17%; 3 alert(s).
```

Files written to the output folder:

| File | Contents |
| --- | --- |
| `report.html` | single-file report with headline figures, hourly chart and tables |
| `summary.csv` | totals, error rates, period, peak hour |
| `status_codes.csv` | count and share per status code |
| `hourly_traffic.csv` | requests and errors per hour |
| `top_clients.csv`, `top_paths.csv` | busiest clients and paths |
| `suspicious_activity.csv` | one row per alert |
| `rejected_records.csv` | file, line number and reason for each bad line |
| `loganalyser.log` | full DEBUG application log |

`suspicious_activity.csv` from the sample:

```
rule,client,first_seen,last_seen,count,detail,example_paths
request_rate,ip-53d7f1691ac1,2026-10-01T11:00:00+11:00,2026-10-01T11:00:39+11:00,200,peak 200 requests within 60s,
failed_login,ip-083182e00cde,2026-10-01T10:00:00+11:00,2026-10-01T10:02:00+11:00,25,peak 25 failed responses within 300s,
sensitive_path,ip-364bcf9ec5dd,2026-10-01T10:30:00+11:00,2026-10-01T10:30:04+11:00,5,5 requests to sensitive paths,/.env /wp-admin/ /wp-login.php /phpmyadmin/ /.git/config
```

Open `docs/sample_output/report.html` in a browser to see the full report.

## Testing

```bash
pytest                               # 78 tests
pytest --cov=loganalyser             # with coverage (97% at submission)
```

Tests cover normal parsing, edge cases (IPv6, missing size, escaped quotes, out-of-order timestamps, window boundaries) and error conditions (missing files, invalid YAML, unsafe YAML tags, bad dates, CSV and HTML injection, raw IP leakage).

Code quality and security checks used during development:

```bash
ruff check .
bandit -r loganalyser scripts
pip-audit -r requirements.txt
```

## Privacy and security

- IP addresses and query strings are personal information under the *Privacy Act 1988*. Both are transformed before analysis, so they never reach any output unless the user explicitly opts out.
- The pseudonymisation key comes from the environment or `.env`, never from code. `.env` is git-ignored.
- Rejected lines are recorded by position only; their raw text is never copied into logs or reports.
- Only synthetic data from RFC 5737 documentation address ranges is stored in this repository.
- `yaml.safe_load` prevents code execution from the config file.

## Third-party libraries

| Library | Licence | Use |
| --- | --- | --- |
| PyYAML | MIT | configuration loading |
| Jinja2 / MarkupSafe | BSD-3-Clause | HTML templating and escaping |
| matplotlib | Matplotlib (PSF-based) | hourly chart |
| python-dotenv | BSD-3-Clause | reading `.env` |
| pytest / pytest-cov | MIT | testing |

## Generative AI disclosure

Claude (Anthropic) was used to help design, draft and review parts of this project. All code was read, run, tested and verified by the author. See the AI disclosure section of the technical report for details.
