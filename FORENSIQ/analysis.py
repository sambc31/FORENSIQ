import json
from collections import defaultdict
from pathlib import Path

IOCS = json.loads((Path(__file__).parent / "demo_data/iocs.json").read_text())
WEIGHTS = {"IOC":40, "Persistence":20, "Frequency":15, "Location":10, "Corroboration":15}


def analyze(evidence):
    events = []
    for item in evidence:
        if item["integrity"] != "Verified":
            continue
        for row in item["events"]:
            events.append(dict(row, id=f"{item['id']}-{row['record']}", evidence_id=item["id"],
                               filename=item["filename"], source=item["source"]))
    events.sort(key=lambda r:(r["time_basis"] != "UTC", r["time_key"], r["id"]))
    groups = defaultdict(list)
    peers = defaultdict(dict)
    for r in events:
        minute = r["time_key"][:16]
        key = (r["evidence_id"], minute, r["username"] or r["ip"] or r["domain"], r["event_type"], r["status"],r["time_basis"])
        groups[key].append(r)
        if r["ip"] and r["time_basis"] == "UTC":
            peers[(minute,r["ip"])][(r["source"].casefold(),r["event_type"])] = r
    findings = []
    for group in groups.values():
        for r in group:
            reasons = {}
            matches = [i for i in IOCS if r[i["type"]].lower().rstrip(".") == i["value"]]
            if matches:
                reasons["IOC"] = ", ".join(i["value"] for i in matches)
            if r["event_type"] == "startup_entry":
                reasons["Persistence"] = "Export explicitly records a startup entry."
            if len(group) >= 5:
                reasons["Frequency"] = f"{len(group)} matching records in one calendar minute (threshold 5)."
            path = r["file_path"].lower().replace(chr(92), "/")
            if path.startswith("/tmp/") or "/appdata/local/temp/" in path:
                reasons["Location"] = "Recorded path is in a configured temporary directory."
            if matches and r["ip"] in [i["value"] for i in matches] and r["time_basis"] == "UTC":
                for (source,kind), peer in peers[(r["time_key"][:16],r["ip"])].items():
                    if source != r["source"].casefold() and kind != r["event_type"]:
                        reasons["Corroboration"] = f"Same test IP and UTC minute in {peer['filename']}, record {peer['record']} ({peer['source']})."
                        break
            score = sum(WEIGHTS[k] for k in reasons)
            severity = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
            r.update(score=score,severity=severity if reasons else "Unflagged")
            if reasons:
                findings.append(dict(r, observed={k:r[k] for k in ("username","status","ip","domain","file_path","file_hash") if r[k]},
                                     matches=matches, breakdown={k:WEIGHTS[k] if k in reasons else 0 for k in WEIGHTS}, explanations=reasons))
    return events, sorted(findings,key=lambda f:(-f["score"], f["time_key"], f["id"]))
