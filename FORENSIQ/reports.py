import csv
import io
import json
import textwrap
from collections import Counter
from database import now

def report_lines(s):
    c = s["case"]
    yield "FORENSIQ | Investigation report"
    yield f"Case {c['id']}  /  Rules and application v{s['version']}"
    yield "Generated "+s["generated"]
    for k,v in c.items():
        if k != "id":
            yield k.capitalize()+": "+v
    yield "EVIDENCE INVENTORY"
    for e in s["evidence"]:
        yield f"{e['id']} | {e['filename']} | {e['size']} bytes | {e['source']} | {e['imported']}"
        yield "Import SHA-256 "+e["sha256"]
        yield "Verified SHA-256 "+e["verified_hash"]+" | "+e["integrity"]+" | "+e["verified_at"]
    yield "ANALYSIS SUMMARY"
    yield f"{len(s['events'])} parsed records; {len(s['findings'])} findings. "+str(dict(Counter(f['severity'] for f in s['findings'])))
    for f in s["findings"]:
        yield f"{f['severity']} | {f['score']}/100 | {f['id']} | {f['event_type']} | {f['timestamp']}"
        yield f"Observed in {f['filename']} record {f['record']} ({f['source']}): "+json.dumps(f["observed"],ensure_ascii=False)
        for k,v in f["explanations"].items():
            yield f"  +{f['breakdown'][k]} {k}: {v}"
        yield f"Review: {f['review']} | {f['review_notes']}"
    yield "TIMELINE | first 12 ordered records"
    for e in s["events"][:12]:
        yield f"{e['timestamp']} ({e['time_basis']}) | {e['event_type']} | {e['source']} | {e['filename']} #{e['record']} | {e['severity']}"
    yield "CHAIN OF CUSTODY"
    for a in s["audit"]:
        yield " | ".join(a.values())
    yield "SCOPE AND LIMITATIONS"
    yield s["limitations"]


def portable_pdf(lines):
    # A simple paginated PDF for Python-only installations.
    lines = [part for line in lines for part in textwrap.wrap(line,92) or [""]]
    pages = [lines[i:i+49] for i in range(0,len(lines),49)]
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               ("<< /Type /Pages /Count %d /Kids [%s] >>"%(len(pages)," ".join(f"{4+2*i} 0 R" for i in range(len(pages))))).encode(),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"]
    for i,page in enumerate(pages):
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F 3 0 R >> >> /Contents {5+2*i} 0 R >>".encode())
        stream = b"0.04 0.12 0.19 rg 0 784 595 58 re f BT /F 14 Tf 1 1 1 rg 38 808 Td (FORENSIQ   /   CASE REPORT) Tj ET BT /F 9 Tf 0.08 0.15 0.2 rg 38 762 Td 14 TL\n"
        for line in page+[f"Page {i+1} of {len(pages)}"]:
            escaped = line.replace(chr(92),chr(92)*2).replace("(",chr(92)+"(").replace(")",chr(92)+")")
            stream += ("("+escaped+") Tj T*\n").encode("cp1252","replace")
        stream += b"ET"
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode()+stream+b"\nendstream")
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index,obj in enumerate(objects,1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n".encode()+obj+b"\nendobj\n")
    pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{pos}\n%%EOF".encode())
    return bytes(pdf)


def export(s,fmt):
    s = dict(s,generated=now())
    if fmt == "json":
        return json.dumps(s,indent=2,ensure_ascii=False).encode()
    if fmt == "csv":
        cols = "id timestamp event_type observed filename record source score severity breakdown explanations review review_notes".split()
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(cols+["case_id","sha256","generated","version","scope"])
        hashes = {e["id"]:e["sha256"] for e in s["evidence"]}
        for f in s["findings"]:
            values=[json.dumps(f[k],ensure_ascii=False) if isinstance(f[k],dict) else f[k] for k in cols]
            writer.writerow([("'"+v if isinstance(v,str) and v.startswith(("=","+","-","@","\t","\r")) else v) for v in values]+[s["case"]["id"],hashes[f["evidence_id"]],s["generated"],s["version"],s["limitations"]])
        return output.getvalue().encode("utf-8-sig")
    if fmt != "pdf":
        raise ValueError("Unsupported report format.")
    try:
        from reportlab.pdfgen.canvas import Canvas
    except ImportError:
        return portable_pdf(report_lines(s))
    out = io.BytesIO()
    pdf = Canvas(out,pagesize=(595,842))
    y = 0
    for line in report_lines(s):
        for part in textwrap.wrap(line,91) or [""]:
            if y < 52:
                if y: pdf.showPage()
                pdf.setFillColorRGB(.04,.12,.19)
                pdf.rect(0,785,595,57,fill=1,stroke=0)
                pdf.setFillColorRGB(1,1,1)
                pdf.setFont("Helvetica-Bold",16)
                pdf.drawString(36,805,"FORENSIQ  /  Investigation report")
                pdf.setFillColorRGB(.06,.12,.18)
                pdf.setFont("Courier",9)
                y = 760
            pdf.drawString(36,y,part)
            y -= 14
    pdf.save()
    return out.getvalue()
