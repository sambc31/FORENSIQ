import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from evidence import digest, parse
from analysis import analyze, IOCS

VERSION = "1.0"
LIMITS = "Authorized local exports only. RAW/IMG metadata and hashes only. Synthetic indicators and heuristic scores require examiner review. A matching hash establishes byte identity at verification time. Source independence relies on examiner labels. Timezone-unknown events have a separate local-time ordering."
REVIEWS = ["Needs Review","Confirmed","Dismissed","False Positive"]
DB = os.getenv("FORENSIQ_DB", str(Path(__file__).with_name("cases.sqlite3")))


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path=None):
    db = sqlite3.connect(path or DB,timeout=20)
    db.row_factory = sqlite3.Row
    db.executescript("""
    CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, data TEXT);
    CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, cid TEXT, data TEXT, bytes BLOB, UNIQUE(cid,id));
    CREATE TABLE IF NOT EXISTS reviews(cid TEXT, fid TEXT, data TEXT, PRIMARY KEY(cid,fid));
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, cid TEXT, time TEXT, actor TEXT, action TEXT, details TEXT);
    """)
    return db


def audit(db,c,action,details):
    db.execute("INSERT INTO audit(cid,time,actor,action,details) VALUES(?,?,?,?,?)",
               (c["id"],now(),c["investigator"],action,details))


def save_case(db, fields, cid=None):
    c = {k:str(fields.get(k,"")).strip() for k in ("title","investigator","date","source","description","notes","status")}
    if not all(c[k] for k in ("title","investigator","source","date")):
        raise ValueError("Enter title, investigator, date and source.")
    from datetime import date
    date.fromisoformat(c["date"])
    if c["status"] not in ("Open","In review","Closed"):
        raise ValueError("Choose a supported case status.")
    if cid:
        case(db,cid)
    c["id"] = cid or "FQ-"+uuid.uuid4().hex[:12]
    db.execute("INSERT INTO cases VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",(c["id"],json.dumps(c)))
    audit(db,c,"Case updated" if cid else "Case created",c["title"])
    return c


def case(db,cid):
    row = db.execute("SELECT data FROM cases WHERE id=?",(cid,)).fetchone()
    if not row:
        raise ValueError("Select an existing case.")
    return json.loads(row[0])


def ingest(db,c,name,data,source):
    source = source.strip()
    if not source:
        raise ValueError("Enter the originating system or evidence source.")
    name = name.replace(chr(92),"/").split("/")[-1]
    checksum = digest(data)
    eid = "EV-"+digest((c["id"]+checksum).encode())[:14]
    if db.execute("SELECT 1 FROM evidence WHERE id=?",(eid,)).fetchone():
        raise ValueError("These bytes have already been imported in this case.")
    events = parse(name,data)
    item = dict(id=eid,filename=name,type=Path(name).suffix.lower(),size=len(data),source=source,
                imported=now(),sha256=checksum,integrity="Pending",events=events)
    db.execute("INSERT INTO evidence VALUES(?,?,?,?)",(eid,c["id"],json.dumps(item),data))
    audit(db,c,"Evidence import",f"{eid} | {name} | {source}")
    audit(db,c,"SHA-256 calculated",f"{eid} | {checksum}")
    verify(db,c,eid)
    return eid


def verify(db,c,eid):
    row = db.execute("SELECT data,bytes FROM evidence WHERE id=? AND cid=?",(eid,c["id"])).fetchone()
    item = json.loads(row[0])
    item["verified_hash"] = digest(row[1])
    item["integrity"] = "Verified" if item["verified_hash"] == item["sha256"] else "WARNING: mismatch"
    item["verified_at"] = now()
    db.execute("UPDATE evidence SET data=? WHERE id=?",(json.dumps(item),eid))
    audit(db,c,"Integrity verification",f"{eid} | {item['integrity']} | {item['verified_hash']}")


def snapshot(db,cid):
    c = case(db,cid)
    items = [json.loads(x[0]) for x in db.execute("SELECT data FROM evidence WHERE cid=? ORDER BY rowid",(cid,))]
    events, findings = analyze(items)
    decisions = {r[0]:json.loads(r[1]) for r in db.execute("SELECT fid,data FROM reviews WHERE cid=?",(cid,))}
    for f in findings:
        f.update(decisions.get(f["id"],dict(review="Needs Review",review_notes="")))
    return dict(case=c,evidence=[{k:v for k,v in x.items() if k!="events"} for x in items],
                events=events,findings=findings,iocs=IOCS,version=VERSION,limitations=LIMITS,
                audit=[dict(r) for r in db.execute("SELECT time,actor,action,details FROM audit WHERE cid=? ORDER BY seq",(cid,))])


def scan(db,c):
    for (eid,) in db.execute("SELECT id FROM evidence WHERE cid=?",(c["id"],)).fetchall():
        verify(db,c,eid)
    s = snapshot(db,c["id"])
    audit(db,c,"Analysis completed",f"Rules v{VERSION} | {len(s['events'])} records | {len(s['findings'])} findings")


def review(db,c,fid,status,notes):
    if status not in REVIEWS or fid not in {f["id"] for f in snapshot(db,c["id"])["findings"]}:
        raise ValueError("Unknown finding or review state.")
    db.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?)",(c["id"],fid,json.dumps(dict(review=status,review_notes=notes))))
    audit(db,c,"Finding review",f"{fid} | {status} | {notes}")
