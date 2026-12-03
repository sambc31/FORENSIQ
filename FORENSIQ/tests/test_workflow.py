import base64
import csv
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from database import connect, ingest, review, scan, snapshot
from demo import load_demo, ROOT
from evidence import parse
from reports import export

class Workflow(unittest.TestCase):
    def setUp(self):
        self.db=connect(":memory:")
        self.addCleanup(self.db.close)
        self.c=load_demo(self.db)
        self.s=self.state()

    def state(self):
        return snapshot(self.db,self.c["id"])

    def test_valid_import(self):
        """Two demo files produce 137 source-linked records."""
        self.assertEqual((len(self.s["evidence"]),len(self.s["events"])),(2,137))
        self.assertTrue(all(e["evidence_id"] for e in self.s["events"]))

    def test_sha256(self):
        """Stored hashes match an independent digest of each input file."""
        for e in self.s["evidence"]:
            self.assertEqual(e["sha256"],hashlib.sha256((ROOT/e["filename"]).read_bytes()).hexdigest())
            self.assertEqual(e["integrity"],"Verified")

    def test_immutable(self):
        """A subsequent scan preserves original and stored input bytes."""
        before=(ROOT/"auth.csv").read_bytes()
        scan(self.db,self.c)
        self.assertEqual(before,(ROOT/"auth.csv").read_bytes())
        self.assertEqual(before,self.db.execute("SELECT bytes FROM evidence WHERE id=?",(self.s["evidence"][0]["id"],)).fetchone()[0])

    def test_unsupported(self):
        """An unsupported extension raises a format error."""
        with self.assertRaisesRegex(ValueError,"Choose"): parse("x.exe",b"fixture")

    def test_invalid(self):
        """Malformed JSON, incomplete CSV, empty and oversized input are rejected."""
        for name,data in [("a.json",b"{"),("a.csv",b"unrelated\nx"),("a.raw",b""),("a.img",bytes(8388609))]:
            with self.subTest(name=name),self.assertRaises(ValueError): parse(name,data)

    def test_ioc(self):
        """A synthetic domain match points to network.csv record 66."""
        f=next(f for f in self.s["findings"] if f["domain"]=="beacon.example.test")
        self.assertEqual((f["filename"],f["record"],f["score"]),("network.csv",66,40))

    def test_benign(self):
        """128 ordinary records remain unflagged."""
        self.assertEqual(sum(r["severity"]=="Unflagged" for r in self.s["events"]),128)

    def test_score(self):
        """Six 70-point auth findings earn 40 + 15 + 15, without unsupported points."""
        high=[r for r in self.s["findings"] if r["severity"]=="High"]
        self.assertEqual(len(high),6)
        self.assertTrue(all(r["score"]==70 and r["breakdown"]==dict(IOC=40,Persistence=0,Frequency=15,Location=0,Corroboration=15) for r in high))

    def test_timeline(self):
        """Offset-aware records sort by UTC; timezone-unknown records stay separate."""
        rows=[dict(timestamp=t,event_type="network",ip="192.0.2.1") for t in ["2026-12-03T11:00:00+03:00","2026-12-03T08:30:00Z","2026-12-02T18:00:00"]]
        ingest(self.db,self.c,"times.json",json.dumps(rows).encode(),"Clock lab")
        events=self.state()["events"]
        self.assertEqual([r["timestamp"] for r in events[:2]],[r["timestamp"] for r in rows[:2]])
        self.assertEqual(events[-1]["time_basis"],"Timezone unknown")

    def test_pdf(self):
        """PDF has a valid header, cross-reference pointer and end marker."""
        data=export(self.s,"pdf")
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        pos=int(data.split(b"startxref")[-1].split()[0])
        self.assertEqual(data[pos:pos+4],b"xref")

    def test_exports(self):
        """JSON and CSV preserve finding IDs, scores and source references."""
        j=json.loads(export(self.s,"json"))
        rows=list(csv.DictReader(io.StringIO(export(self.s,"csv").decode("utf-8-sig"))))
        self.assertEqual([(r["id"],r["score"],r["filename"]) for r in rows],[(f["id"],str(f["score"]),f["filename"]) for f in j["findings"]])

    def test_audit(self):
        """Audit includes actor and time for creation, import, hashing, verification and analysis."""
        entries=self.s["audit"]
        self.assertTrue({"Case created","Evidence import","SHA-256 calculated","Integrity verification","Analysis completed"} <= {r["action"] for r in entries})
        self.assertTrue(all(r["time"] and r["actor"] for r in entries))

    def test_review(self):
        """Review status and note survive reanalysis with no duplicate findings."""
        fid=self.s["findings"][0]["id"]
        review(self.db,self.c,fid,"Confirmed","Source record checked.")
        scan(self.db,self.c)
        s=self.state()
        self.assertEqual(len(s["findings"]),9)
        self.assertEqual(s["findings"][0]["review_notes"],"Source record checked.")
        self.assertTrue(any(r["action"]=="Finding review" for r in s["audit"]))

    def test_mismatch(self):
        """Changed working bytes generate a warning and exclude their records."""
        eid=self.s["evidence"][0]["id"]
        self.db.execute("UPDATE evidence SET bytes=? WHERE id=?",(b"changed fixture",eid))
        scan(self.db,self.c)
        s=self.state()
        self.assertIn("mismatch",s["evidence"][0]["integrity"])
        self.assertFalse(any(r["evidence_id"]==eid for r in s["events"]))

    def test_duplicate(self):
        """Duplicate bytes are rejected even with a different filename or source."""
        with self.assertRaisesRegex(ValueError,"already"):
            ingest(self.db,self.c,"copy.csv",(ROOT/"auth.csv").read_bytes(),"Other")

    def test_raw(self):
        """A RAW file receives integrity metadata and zero parsed records."""
        ingest(self.db,self.c,"disk.raw",b"synthetic image bytes","Disk copy")
        s=self.state()
        self.assertEqual(s["evidence"][-1]["integrity"],"Verified")
        self.assertEqual(len(s["events"]),137)

