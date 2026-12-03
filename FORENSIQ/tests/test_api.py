"""Exercise real HTTP request parsing, transactions and responses with a memory transport."""
import base64
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import Handler

class Transport:
    def __init__(self,request):
        self.reader=io.BytesIO(request)
        self.response=bytearray()
    def makefile(self,*args):
        return self.reader
    def sendall(self,data):
        self.response.extend(data)
    def setsockopt(self,*args):
        pass

class QuietHandler(Handler):
    def log_message(self,*args):
        pass

class InterfaceRoutes(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patcher=patch("database.DB",str(Path(folder.name)/"cases.db"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def call(self,route,p,expected=200):
        data=json.dumps(p).encode()
        headers=f"POST /{route} HTTP/1.0\r\nHost: 127.0.0.1:8765\r\nOrigin: http://127.0.0.1:8765\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n"
        sock=Transport(headers.encode()+data)
        QuietHandler(sock,("127.0.0.1",10001),SimpleNamespace(server_port=8765))
        h,body=sock.response.split(b"\r\n\r\n",1)
        self.assertIn(f" {expected} ".encode(),h.splitlines()[0],body[:150])
        return json.loads(body)

    def test_demo_to_download(self):
        """Demo, scan, review, ML availability, reports and audit work via HTTP handlers."""
        self.assertEqual(self.call("cases",{}),[])
        c=self.call("demo",{})
        p={"cid":c["id"]}
        s=self.call("scan",p)
        self.assertEqual(len(s["events"]),137)
        fid=s["findings"][0]["id"]
        self.call("review",dict(p,fid=fid,review="Confirmed",notes="Checked source."))
        s=self.call("state",p)
        self.assertEqual(s["findings"][0]["review"],"Confirmed")
        ml=self.call("ml",p)
        self.assertTrue("message" in ml or "rows" in ml)
        for fmt in ["pdf","csv","json"]:
            data=base64.b64decode(self.call("report",dict(p,format=fmt))["data"])
            self.assertGreater(len(data),100)
        self.assertEqual(sum(a["action"]=="Report generated" for a in self.call("state",p)["audit"]),3)

    def test_case_and_upload(self):
        """Case edit, valid upload and rejected upload persist only successful changes."""
        c=self.call("save",dict(title="Lab",date="2026-12-03",investigator="Examiner",source="Sensor",status="Open"))
        c["title"]="Edited"
        self.assertEqual(self.call("save",c)["title"],"Edited")
        p=dict(cid=c["id"],filename="export.json",source="Sensor",data=base64.b64encode(b'[{"timestamp":"2026-12-03T00:00:00Z","event_type":"network","ip":"192.0.2.10"}]').decode())
        self.assertEqual(len(self.call("import",p)["events"]),1)
        self.call("import",dict(p,filename="broken.csv",data="ew=="),400)
        self.assertEqual(len(self.call("state",p)["evidence"]),1)

