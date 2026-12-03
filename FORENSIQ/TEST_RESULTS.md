# FORENSIQ validation results

Executed on Windows using Python 3.14. The 18 core and HTTP-handler tests passed. Each line below describes the expected behavior. The observed result follows each assertion group. HTTP handler tests submit HTTP messages using an in-memory transport, including real SQLite commits and report serialization.

## Executed assertions


```text
test_case_and_upload (test_api.InterfaceRoutes.test_case_and_upload)
Case edit, valid upload and rejected upload persist only successful changes. ... ok
test_demo_to_download (test_api.InterfaceRoutes.test_demo_to_download)
Demo, scan, review, ML availability, reports and audit work via HTTP handlers. ... ok
test_audit (test_workflow.Workflow.test_audit)
Audit includes actor and time for creation, import, hashing, verification and analysis. ... ok
test_benign (test_workflow.Workflow.test_benign)
128 ordinary records remain unflagged. ... ok
test_duplicate (test_workflow.Workflow.test_duplicate)
Duplicate bytes are rejected even with a different filename or source. ... ok
test_exports (test_workflow.Workflow.test_exports)
JSON and CSV preserve finding IDs, scores and source references. ... ok
test_immutable (test_workflow.Workflow.test_immutable)
A subsequent scan preserves original and stored input bytes. ... ok
test_invalid (test_workflow.Workflow.test_invalid)
Malformed JSON, incomplete CSV, empty and oversized input are rejected. ... ok
test_ioc (test_workflow.Workflow.test_ioc)
A synthetic domain match points to network.csv record 66. ... ok
test_mismatch (test_workflow.Workflow.test_mismatch)
Changed working bytes generate a warning and exclude their records. ... ok
test_pdf (test_workflow.Workflow.test_pdf)
PDF has a valid header, cross-reference pointer and end marker. ... ok
test_raw (test_workflow.Workflow.test_raw)
A RAW file receives integrity metadata and zero parsed records. ... ok
test_review (test_workflow.Workflow.test_review)
Review status and note survive reanalysis with no duplicate findings. ... ok
test_score (test_workflow.Workflow.test_score)
Six 70-point auth findings earn 40 + 15 + 15, without unsupported points. ... ok
test_sha256 (test_workflow.Workflow.test_sha256)
Stored hashes match an independent digest of each input file. ... ok
test_timeline (test_workflow.Workflow.test_timeline)
Offset-aware records sort by UTC; timezone-unknown records stay separate. ... ok
test_unsupported (test_workflow.Workflow.test_unsupported)
An unsupported extension raises a format error. ... ok
test_valid_import (test_workflow.Workflow.test_valid_import)
Two demo files produce 137 source-linked records. ... ok

----------------------------------------------------------------------
Ran 18 tests in 0.392s

OK
```

## Additional checks

The local server started on port 8765. Node validated the JavaScript syntax. The integrated browser could not reach the loopback server. Browser interaction and the optional Streamlit, Plotly, ReportLab and scikit-learn paths remain unverified in this environment because local browser connectivity and package index access were unavailable. The sample PDF used the offline renderer. Run python tests/browser_smoke.py locally with Chrome installed to exercise the interface. Set CHROME_BIN to another installed Chromium executable if needed.
