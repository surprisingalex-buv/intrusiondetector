# intrusiondetector

The demo compares its merge-sort, binary-search, trie-search, and sliding-window
pipeline with straightforward brute-force baselines. After the run, it writes
JSON and human-readable audit reports with metadata, benchmark timings, and
detected alerts, including readable UTC timestamps.

## Setup and run

Requirements: Python 3.7 or later. The program uses only the Python standard
library, so no additional packages are needed. Run the following commands from
the project directory.

Create and activate a virtual environment (recommended):

```sh
python3 -m venv .venv
source .venv/bin/activate
```

On Windows, activate it with `.venv\Scripts\activate` instead.

Generate the two threat-feed files required by the audit, then start the
program:

```sh
python prerequisites/generate_bot_ips.py
python prerequisites/generate_signatures.py
python main.py
```

The generators create a project-level `storage/` directory when needed and
write `bot_ips.json` and `signatures.json` there. The program reads those feeds,
creates `sample_access.log` in `storage/`, and creates a `reports/` directory
when needed.
Each run writes a new matching pair of UTC-timestamped
`audit_report_YYYY-MM-DD_HH-MM-SS-microseconds_UTC.json` and `.txt` files
inside `reports/`. If either threat-feed file is missing, the audit stops with
a warning; rerun the matching generator to recreate it.