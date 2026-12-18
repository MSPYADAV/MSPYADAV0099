# LogLens

LogLens is a local Streamlit dashboard for inspecting application logs. It parses common timestamp/severity lines, safely filters results, redacts sensitive values from the UI and CSV export, and highlights documented suspicious patterns.

## Features

- Upload `.log` and `.txt` files
- Parse ISO-style timestamps and `DEBUG`, `INFO`, `WARNING`, `ERROR`, and `CRITICAL` levels
- Filter by level and search redacted text
- Dashboard metrics and severity/alert charts
- Transparent detection rules, including repeated authentication failures (three or more)
- Redaction of password-like assignments, tokens, bearer credentials, IPv4 addresses, and email addresses
- Download the filtered, redacted report as CSV

## Requirements

- Windows 11
- Python 3.10 or later

## Run on Windows 11

From the repository root in PowerShell:

```powershell
cd LogLens
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks activation, run this once for the current terminal and retry:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Open the local URL shown by Streamlit (normally `http://localhost:8501`), then upload `sample_data/sample_application.log`.

## Tests

With the virtual environment activated:

```powershell
python -m unittest discover -s tests -v
```

## Detection rules

Rules are deliberately simple and visible: authentication-failure phrases, three or more failures in one file, privilege-escalation wording, common injection indicators, and credential-like assignments. A match is an investigation signal, not proof of malicious activity.

## Security and privacy

LogLens does not require API keys or external services. The app redacts values before displaying or exporting them, but raw uploaded data remains in the active Streamlit process. Do not upload production logs to an untrusted machine.

## Project layout

```text
LogLens/
├── app.py                 # Streamlit interface
├── src/loglens/           # Parser, redaction, and detection logic
├── tests/                 # Unit tests
└── sample_data/           # Safe demonstration log
```
