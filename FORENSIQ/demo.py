from datetime import datetime, timedelta, timezone
import csv
from pathlib import Path
from database import save_case, ingest, scan

ROOT = Path(__file__).parent / "demo_data"


def generate():
    base = datetime(2026,12,3,9,tzinfo=timezone.utc)
    for kind in ("auth","network"):
        with (ROOT / (kind+".csv")).open("w",newline="",encoding="utf-8") as out:
            writer = csv.writer(out)
            writer.writerow(["timestamp","event_type","username","ip","domain","status","file_path"])
            for n in range(64):
                writer.writerow([(base+timedelta(minutes=n)).isoformat(),kind,"student-"+str(n%9),
                                 "192.0.2."+str(n%20+1),"portal.example.test" if kind=="network" else "",
                                 "success" if kind=="auth" else "",""])
            for n in range(6 if kind=="auth" else 1):
                writer.writerow([(base+timedelta(minutes=70,seconds=n)).isoformat(),kind,"lab-user",
                                 "203.0.113.42","","failed" if kind=="auth" else "",""])
            if kind=="network":
                writer.writerow([(base+timedelta(minutes=80)).isoformat(),kind,"lab-user","192.0.2.8","beacon.example.test","",""])
            else:
                writer.writerow([(base+timedelta(minutes=81)).isoformat(),"startup_entry","lab-user","","","","/tmp/lab-helper"])


def load_demo(db):
    c = save_case(db,dict(title="Campus lab · synthetic investigation",investigator="Demo examiner",date="2026-12-03",
                          source="Fictional campus lab",description="Synthetic activity from two independent lab exports.",status="Open"))
    for kind,source in [("auth","Identity service"),("network","Gateway sensor")]:
        path = ROOT / (kind+".csv")
        ingest(db,c,path.name,path.read_bytes(),source)
    scan(db,c)
    return c

if __name__ == "__main__":
    generate()
