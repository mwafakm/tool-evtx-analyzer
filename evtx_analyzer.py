#!/usr/bin/env python3
"""
EVTX Analyzer — Windows Security event analysis for DFIR triage.

Reads exported Windows event logs (XML from Event Viewer / wevtutil, JSON,
or CSV) and — when the optional `python-evtx` package is installed — native
.evtx files. Detects the events an investigator checks first:

  4624/4625  successful / failed logons (+ brute-force bursts)
  4672       special privileges assigned (admin logon)
  4720/4726  local account created / deleted
  4732       member added to a privileged group
  7045       new service installed (persistence)
  1102       Security log cleared (anti-forensics)
  4688       new process created
  4104       PowerShell script-block logging

Read-only by design: it never modifies the evidence it examines.
Author: Mwafak Ali Al-Mustafa — Cyber Security Engineer, Digital Forensics.
"""
import argparse, csv, json, sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

EVENT_NAMES = {
    4624: "Successful logon", 4625: "Failed logon",
    4672: "Special privileges assigned", 4720: "User account created",
    4726: "User account deleted", 4732: "Member added to local group",
    7045: "Service installed", 1102: "Security log cleared",
    4688: "Process created", 4104: "PowerShell script block",
    4648: "Logon with explicit credentials", 4776: "NTLM authentication",
}
SEVERITY = {1102: "critical", 4732: "high", 4720: "high", 7045: "high",
            4672: "medium", 4625: "medium", 4104: "medium"}


def _norm(raw):
    """Normalize one raw event dict to the internal shape."""
    def g(*keys):
        for k in keys:
            if raw.get(k) not in (None, ""):
                return raw[k]
        return ""
    try:
        eid = int(g("EventID", "event_id", "Id"))
    except (TypeError, ValueError):
        return None
    return {
        "event_id": eid,
        "time": str(g("TimeCreated", "time", "timestamp")),
        "computer": str(g("Computer", "computer")),
        "user": str(g("TargetUserName", "user", "SubjectUserName")),
        "source_ip": str(g("IpAddress", "source_ip", "WorkstationName")),
        "channel": str(g("Channel", "channel")),
        "details": {k: str(v) for k, v in raw.items() if v not in (None, "")},
    }


def parse_xml(text):
    events = []
    root = ET.fromstring(text) if text.strip().startswith("<Events") else None
    nodes = root.findall("e:Event", NS) if root is not None else [ET.fromstring(text)]
    for node in nodes:
        raw = {}
        system = node.find("e:System", NS)
        if system is not None:
            for child in system:
                tag = child.tag.split("}")[-1]
                raw[tag] = child.get("SystemTime") or (child.text or "").strip()
        for data in node.findall(".//e:Data", NS):
            if data.get("Name"):
                raw[data.get("Name")] = (data.text or "").strip()
        ev = _norm(raw)
        if ev:
            events.append(ev)
    return events


def parse_json(text):
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("events", [data])
    return [e for e in (_norm(d) for d in data) if e]


def parse_csv(text):
    return [e for e in (_norm(r) for r in csv.DictReader(text.splitlines())) if e]


def parse_evtx_binary(path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        raise SystemExit(
            "Native .evtx needs the optional python-evtx package: "
            "pip install python-evtx. "
            "Or export XML/JSON/CSV from Event Viewer and analyze that instead.")
    events = []
    with Evtx(path) as log:
        for record in log.records():
            try:
                events.extend(parse_xml(record.xml()))
            except ET.ParseError:
                continue
    return events


def load_events(path):
    if path.lower().endswith(".evtx"):
        return parse_evtx_binary(path)
    text = open(path, encoding="utf-8-sig").read()
    if path.lower().endswith(".xml"):
        return parse_xml(text)
    if path.lower().endswith(".json"):
        return parse_json(text)
    if path.lower().endswith(".csv"):
        return parse_csv(text)
    raise SystemExit(f"Unsupported file type: {path} (use .evtx, .xml, .json or .csv)")


def analyze(events, brute_threshold=10):
    counts = Counter(e["event_id"] for e in events)
    findings = []

    def add(sev, title, ev, note=""):
        findings.append({"severity": sev, "title": title, "event_id": ev["event_id"],
                         "time": ev["time"], "user": ev["user"],
                         "source_ip": ev["source_ip"], "computer": ev["computer"],
                         "note": note})

    fails_by_ip = defaultdict(list)
    for e in events:
        eid = e["event_id"]
        if eid == 4625:
            fails_by_ip[e["source_ip"] or "?"].append(e)
        if eid in SEVERITY and eid != 4625:
            add(SEVERITY[eid], EVENT_NAMES.get(eid, f"Event {eid}"), e)
    for ip, fails in fails_by_ip.items():
        if len(fails) >= brute_threshold:
            add("high", f"Brute-force burst: {len(fails)} failed logons", fails[0],
                note=f"source {ip}")
    # success after many failures from same IP = possible compromise
    success_ips = {e["source_ip"] for e in events if e["event_id"] == 4624}
    for ip in success_ips & set(fails_by_ip):
        if len(fails_by_ip[ip]) >= brute_threshold:
            ev = next(e for e in events if e["event_id"] == 4624 and e["source_ip"] == ip)
            add("critical", "Successful logon after brute-force burst", ev,
                note=f"{len(fails_by_ip[ip])} failures preceded success from {ip}")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["time"]))
    times = sorted(e["time"] for e in events if e["time"])
    return {
        "total_events": len(events),
        "time_range": {"first": times[0] if times else None,
                       "last": times[-1] if times else None},
        "event_counts": {str(k): {"name": EVENT_NAMES.get(k, "Other"), "count": v}
                         for k, v in counts.most_common()},
        "failed_logons_by_source": {k: len(v) for k, v in
                                    sorted(fails_by_ip.items(), key=lambda x: -len(x[1]))},
        "findings": findings,
    }


def print_report(report):
    print(f"Events analyzed : {report['total_events']}")
    tr = report["time_range"]
    print(f"Time range      : {tr['first']}  ->  {tr['last']}")
    print("\nEvent breakdown:")
    for eid, info in report["event_counts"].items():
        print(f"  {eid:>6}  {info['name']:<38} {info['count']}")
    if report["failed_logons_by_source"]:
        print("\nFailed logons by source:")
        for ip, n in report["failed_logons_by_source"].items():
            print(f"  {ip:<20} {n}")
    print(f"\nFindings ({len(report['findings'])}):")
    for f in report["findings"]:
        print(f"  [{f['severity'].upper():<8}] {f['time']}  {f['title']}"
              f"  user={f['user'] or '-'} src={f['source_ip'] or '-'}"
              + (f"  ({f['note']})" if f["note"] else ""))


def main(argv=None):
    p = argparse.ArgumentParser(description="Windows EVTX / Security event analyzer for DFIR triage")
    p.add_argument("file", help=".evtx, exported .xml, .json or .csv event log")
    p.add_argument("--json", action="store_true", help="emit JSON report")
    p.add_argument("--brute-threshold", type=int, default=10,
                   help="failed logons from one source that count as a burst (default 10)")
    args = p.parse_args(argv)
    report = analyze(load_events(args.file), args.brute_threshold)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
