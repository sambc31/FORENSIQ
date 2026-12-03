"""Exercise the offline UI with installed Chromium. Uses an isolated temporary case DB."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from http.server import ThreadingHTTPServer
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import Handler
import database

HARNESS = r"""<!doctype html><title>UI workflow tests</title><iframe src="/" style="width:1280px;height:900px"></iframe>
<script>
const frame=document.querySelector('iframe'), steps=[];
async function wait(fn){for(let i=0;i<500;i++){if(fn())return;await new Promise(r=>setTimeout(r,20))}throw Error('Timed out after '+steps.at(-1))}
frame.onload=async()=>{
const d=frame.contentDocument,q=s=>d.querySelector(s),click=s=>q(s).click(),assert=(v,m)=>{if(!v)throw Error(m);steps.push(m)},ready=()=>wait(()=>!q('body').inert&&q('#busy').hidden),nav=i=>click('[data-page="'+i+'"]');
try{
await wait(()=>q('#new'));click('#demo');await ready();assert(q('article').innerText.includes('137'),'Demo dashboard shows 137 records');
nav(2);assert(q('article').innerText.includes('Verified'),'Inventory shows verified hashes');
nav(3);click('#scan');await ready();q('#q').value='beacon.example.test';q('#q').dispatchEvent(new frame.contentWindow.Event('input',{bubbles:true}));assert(d.querySelectorAll('#rows tbody tr').length===1,'Finding search narrows to one domain record');
nav(4);assert(q('article').innerText.includes('203.0.113.42'),'IOC view shows test IP');
nav(5);click('#model');await ready();assert(q('#modelout').innerText.length>0,'Model action returns availability or results');
nav(6);q('[data-filter="severity"]').value='High';q('[data-filter="severity"]').dispatchEvent(new frame.contentWindow.Event('input',{bubbles:true}));assert(d.querySelectorAll('#rows tbody tr').length===6,'Timeline filter returns six high-priority events');
nav(7);q('[name="review"]').value='Confirmed';q('[name="notes"]').value='Synthetic browser check';q('#decision').requestSubmit();await ready();assert(q('[name="review"]').value==='Confirmed','Review persists');
nav(8);assert(q('article').innerText.includes('Synthetic browser check'),'Audit includes saved review');
nav(9);for(const fmt of ['pdf','json','csv']){click('[data-fmt="'+fmt+'"]');await ready();assert(q('#msg').innerText.includes('Generated'),'Downloaded '+fmt)}
nav(10);assert(q('article').innerText.includes('Analysis scope'),'Scope page renders');
nav(1);click('#new');for(const [k,v] of Object.entries({title:'UI test case',investigator:'Test examiner',source:'Synthetic sensor',date:'2026-12-03'}))q('[name="'+k+'"]').value=v;q('#caseform').requestSubmit();await ready();assert(q('#sub').innerText==='UI test case','New case created');
nav(2);const transfer=new frame.contentWindow.DataTransfer();transfer.items.add(new frame.contentWindow.File(['timestamp,event_type,ip\n2026-12-03T10:00:00Z,network,203.0.113.42'],'upload.csv',{type:'text/csv'}));q('[type=file]').files=transfer.files;q('#upload').requestSubmit();await ready();assert(q('article').innerText.includes('upload.csv'),'File input imports evidence');
await fetch('/done',{method:'POST',body:JSON.stringify({steps})});
}catch(e){await fetch('/done',{method:'POST',body:JSON.stringify({steps,error:String(e)})})}
};
</script>"""

def main():
    done=threading.Event()
    result={}
    class Harness(Handler):
        def log_message(self,*args): pass
        def do_GET(self):
            if self.path=="/test":
                self.send_data(HARNESS.encode(),"text/html")
            else: super().do_GET()
        def do_POST(self):
            if self.path=="/done":
                result.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_data({})
                done.set()
            else: super().do_POST()
    browser=os.environ.get("CHROME_BIN") or shutil.which("chromium") or r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
        database.DB=str(Path(temp)/"test.sqlite3")
        service=ThreadingHTTPServer(("127.0.0.1",0),Harness)
        threading.Thread(target=service.serve_forever,daemon=True).start()
        proc=subprocess.Popen([browser,"--headless","--disable-gpu","--disable-background-networking","--no-first-run","--user-data-dir="+str(Path(temp)/"profile"),f"http://127.0.0.1:{service.server_port}/test"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            if not done.wait(40): raise RuntimeError("Headless browser did not submit a result")
            print(json.dumps(result,indent=2))
            if "error" in result: raise RuntimeError(result["error"])
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            service.shutdown()
            service.server_close()

if __name__=="__main__": main()
