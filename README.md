# intrusiondetector

The demo compares its merge-sort, binary-search, trie-search, and sliding-window
pipeline with straightforward brute-force baselines. After the run, it writes
`audit_report.json` with the audit metadata, benchmark timings, and detected
alerts, including both Unix and readable UTC timestamps.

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

The program creates `sample_access.log` and writes the final results to
`audit_report.json`. If either threat-feed file is missing, the audit stops
with a warning; rerun the matching generator to recreate it.