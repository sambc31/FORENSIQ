"""Offline local web application. Launch with python app.py."""
import base64
import binascii
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from contextlib import closing

from database import connect, case, save_case, snapshot, ingest, scan, audit, review
from demo import load_demo
from reports import export
from anomaly_detection import model

STATIC = Path(__file__).parent / "web"


class Handler(BaseHTTPRequestHandler):
    def send_data(self, data, kind="application/json", status=200):
        if kind == "application/json":
            data = json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type",kind)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        assets = {"/":("index.html","text/html; charset=utf-8"),"/ui.js":("ui.js","application/javascript"),"/style.css":("style.css","text/css")}
        if path in assets:
            file,kind = assets[path]
            self.send_data((STATIC/file).read_bytes(),kind)
        else:
            self.send_error(404)

    def do_POST(self):
        try:
            host = self.headers.get("Host","")
            if host not in {f"127.0.0.1:{self.server.server_port}",f"localhost:{self.server.server_port}"} or self.headers.get("Origin") not in (None,"http://"+host) or self.headers.get_content_type()!="application/json":
                self.send_error(403)
                return
            n = int(self.headers.get("Content-Length","0"))
            if not 0<n<12*1024*1024:
                raise ValueError("Request exceeds the upload limit.")
            p = json.loads(self.rfile.read(n))
            with closing(connect()) as db, db:
                db.execute("BEGIN")
                action=self.path
                if action=="/cases":
                    result=[json.loads(r[0]) for r in db.execute("SELECT data FROM cases ORDER BY rowid DESC")]
                elif action=="/demo":
                    result=load_demo(db)
                elif action=="/save":
                    result=save_case(db,p,p.get("id"))
                else:
                    c=case(db,p["cid"])
                    if action=="/import":
                        ingest(db,c,p["filename"],base64.b64decode(p["data"],validate=True),p["source"])
                        scan(db,c)
                    elif action=="/scan":
                        scan(db,c)
                    elif action=="/review":
                        review(db,c,p["fid"],p["review"],p["notes"])
                    elif action=="/report":
                        audit(db,c,"Report generated",p["format"].upper())
                        data=export(snapshot(db,c["id"]),p["format"])
                        result={"data":base64.b64encode(data).decode()}
                    elif action=="/ml":
                        result=model(snapshot(db,c["id"])["events"])
                    elif action!="/state":
                        raise ValueError("Unknown action.")
                    if action not in ("/report","/ml"):
                        result=snapshot(db,c["id"])
            self.send_data(result)
        except (ValueError, KeyError, TypeError, binascii.Error) as exc:
            self.send_data({"error":str(exc)},status=400)


def server(port=8765):
    return ThreadingHTTPServer(("127.0.0.1",port),Handler)

if __name__=="__main__":
    http=server(int(sys.argv[1]) if len(sys.argv)>1 else 8765)
    print(f"FORENSIQ is ready at http://127.0.0.1:{http.server_port}",flush=True)
    http.serve_forever()
