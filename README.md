# Forensic case timeline

Reads a folder of digital evidence, puts every event on one timeline in an SQL database, flags activity worth checking and writes a report.

[![Tests](https://github.com/yashrathod-hub/forensic-case-timeline/actions/workflows/tests.yml/badge.svg)](https://github.com/yashrathod-hub/forensic-case-timeline/actions/workflows/tests.yml)

![Report for the sample case](docs/report.png)

An investigation often has evidence from several places: a server, a laptop, a phone. Each one stores time in its own way. This tool converts them all to UTC, so you can see what happened first and which events belong together.

## What it reads

| Evidence | File |
| --- | --- |
| Chrome, Edge and Brave history and downloads | `History` |
| Firefox history | `places.sqlite` |
| Linux SSH logins | `auth.log`, `secure` |
| Apache and nginx requests | `access.log` |
| Android messages and calls | `mmssms.db`, `calllog.db` |
| iPhone messages and calls | `sms.db`, `CallHistory.storedata` |
| Photo time, camera and location | `.jpg`, `.jpeg` |
| File system times from The Sleuth Kit | `.body`, `bodyfile` |

Files are recognised by name. Every other file is still hashed and listed.

## Try it

You need Python 3.10 or later and no other packages.

```
python make_sample_case.py
python -m casetimeline new case.db sample_evidence --year 2026
python -m casetimeline report case.db report.html
```

The sample is a made-up case. It prints:

```
Findings:
  high    Login from 203.0.113.7 after password guessing [T1078]
  high    SQL injection attempts from 203.0.113.7 [T1190]
  high    203.0.113.7 appears in 2 evidence files
  medium  Password guessing from 203.0.113.7 [T1110]
  medium  Search for hidden pages from 203.0.113.7 [T1595.003]
  low     Program or script downloaded in a browser
  info    Deleted files are still listed on the disk
```

Codes such as T1110 are MITRE ATT&CK techniques. Open `report.html` in a browser to search the timeline and see the events behind each finding.

## Other commands

Ask your own questions in SQL:

```
python -m casetimeline query case.db "SELECT time, action, detail FROM events WHERE kind = 'login'"
```

Save the full timeline for Excel:

```
python -m casetimeline export case.db timeline.csv
```

Check that the evidence has not changed:

```
python -m casetimeline verify case.db
```

Some logs and photos store local time without saying which zone. Set it with `--timezone Europe/London`. On Windows, run `pip install tzdata` first.

## How it protects the evidence

- Each file is hashed with SHA-256 before it is read.
- Databases are copied, and only the copy is opened.
- The case file cannot be saved inside the evidence folder.
- Text from the evidence is escaped in the report, so a hostile log line cannot run as code.

## How it works

```
evidence folder -> parsers -> case.db -> rules -> report.html or timeline.csv
```

| File | Job |
| --- | --- |
| `casetimeline/parsers/` | One reader for each kind of evidence |
| `casetimeline/store.py` | Hashes the evidence and fills the database |
| `casetimeline/rules.py` | Searches for suspicious patterns |
| `casetimeline/report.py` | Writes the HTML report and CSV |

Run the tests with `python -m unittest`. They include the sample case with its known answers, damaged files and hostile input.

## Limits

- A finding is a lead to check. It is not proof, and a case with no findings can still hold something important.
- The phone readers have only been tested on made-up databases. Chrome history was tested with a file from a real browser.
- It cannot open disk images, or Cellebrite `.ufdr` and XRY case files. Export the files first.
- It does not recover deleted database records.
- Clocks can be wrong. The tool converts time zones but cannot correct a device's clock.
- Logs without a year all get the year you give, so split a log that runs over New Year.

This is a learning project and has not been validated for casework. Only use it on data you own or have legal authority to examine, and never upload real evidence here.
