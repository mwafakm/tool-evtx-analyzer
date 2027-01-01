# 🪟 EVTX Analyzer

**Windows Security event analysis for DFIR triage** — point it at an exported
event log and it surfaces what an investigator checks first: brute-force
bursts, successful logons after failures, new accounts, privilege grants,
new services, and cleared logs.

Built by [Mwafak Ali Al-Mustafa](https://github.com/mwafakm) — Cyber Security
Engineer, Digital Forensics.

## ✨ What it detects

- 🔐 **4624 / 4625** — successful & failed logons, brute-force bursts per source
- 🚨 **Success after a brute-force burst** — possible compromise, flagged critical
- 👑 **4672** — special privileges assigned (admin logon)
- 👤 **4720 / 4726 / 4732** — account created/deleted, added to Administrators
- 🧩 **7045** — new service installed (persistence)
- 🧹 **1102** — Security log cleared (anti-forensics)
- ⚙️ **4688 / 4104** — process creation, PowerShell script blocks

## 🚀 Usage

```bash
# Analyze the included synthetic sample (a full attack story)
python3 evtx_analyzer.py sample_data/sample_events.json

# Exported XML from Event Viewer / wevtutil
python3 evtx_analyzer.py Security.xml

# JSON or CSV exports
python3 evtx_analyzer.py events.json --json > report.json

# Native .evtx (optional dependency)
pip install python-evtx
python3 evtx_analyzer.py Security.evtx
```

Example output:

```text
Events analyzed : 21
Event breakdown:
    4625  Failed logon                           14
    4624  Successful logon                        2
    1102  Security log cleared                    1
Findings (7):
  [CRITICAL] ... Successful logon after brute-force burst  user=admin src=203.0.113.66
  [CRITICAL] ... Security log cleared                     user=admin
  [HIGH    ] ... User account created                    user=svc-backup
```

## 🧪 Tests

```bash
python3 -m unittest discover -s tests -v
```

## 🗺️ Roadmap

- Timeline export (CSV/JSON) merged with DF Toolkit output
- Logon type analysis (2/3/10) and RDP-specific detections
- Sigma-rule cross-reference for each finding

## 📄 License

MIT — see [LICENSE](LICENSE). Sample data is synthetic; never analyze or
share real production logs publicly.
