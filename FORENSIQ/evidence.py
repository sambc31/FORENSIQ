import csv
import hashlib
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 5000
FIELDS = "timestamp event_type username ip domain status file_path file_hash".split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse(name, data):
    ext = Path(name).suffix.lower()
    if ext not in {".csv", ".json", ".img", ".raw"}:
        raise ValueError("Choose a CSV, JSON, RAW or IMG file.")
    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("Each file must contain 1 byte to 8 MiB.")
    if ext in {".img", ".raw"}:
        return []
    try:
        content = data.decode("utf-8-sig")
        if ext == ".csv":
            reader = csv.DictReader(io.StringIO(content, newline=""), strict=True)
            if len(set(reader.fieldnames or [])) != len(reader.fieldnames or []):
                raise ValueError("Duplicate column names.")
            rows = list(reader)
        else:
            rows = json.loads(content)
    except (UnicodeError, csv.Error, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid UTF-8 CSV or JSON structure.") from exc
    if not isinstance(rows, list) or not 0 < len(rows) <= MAX_ROWS:
        raise ValueError("Provide an array or table containing 1–5000 records.")
    events = []
    for index, row in enumerate(rows, 1):
        try:
            if not isinstance(row, dict) or None in row or any(
                not isinstance(v, str) or len(v) > 1024 or any(ord(c)<32 for c in v)
                for v in row.values()
            ):
                raise ValueError("Use single-line text values up to 1024 characters.")
            r = {k: row.get(k, "").strip() for k in FIELDS}
            t = datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))
            if "T" not in r["timestamp"] and " " not in r["timestamp"]:
                raise ValueError("Include date and time.")
            if r["event_type"] not in {"auth", "network", "startup_entry"}:
                raise ValueError("event_type must be auth, network or startup_entry.")
            if r["event_type"] == "auth" and (not r["username"] or r["status"] not in {"success","failed"}):
                raise ValueError("Auth requires username and status success or failed.")
            if r["event_type"] == "network" and not (r["ip"] or r["domain"]):
                raise ValueError("Network records need ip or domain.")
            if r["event_type"] == "startup_entry" and not r["file_path"]:
                raise ValueError("Startup entries need file_path.")
            if r["ip"]:
                ipaddress.ip_address(r["ip"])
            if r["file_hash"] and not re.fullmatch("[0-9a-fA-F]{64}", r["file_hash"]):
                raise ValueError("file_hash must contain 64 hexadecimal characters.")
            r.update(record=index, time_basis="UTC" if t.tzinfo else "Timezone unknown",
                     time_key=(t.astimezone(timezone.utc) if t.tzinfo else t).isoformat(timespec="microseconds"))
            events.append(r)
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"Record {index}: {exc}") from exc
    return events
