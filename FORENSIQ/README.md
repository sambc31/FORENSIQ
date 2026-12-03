# FORENSIQ
Intelligent Digital Evidence Triage · IT HAPPENS @ RAALE #16 · Rathinam Technical Campus

## Start the demo
Extract the ZIP into a writable folder. Open a terminal in the folder containing app.py. Python 3.10 or newer is required.

```powershell
python app.py
```

Open http://127.0.0.1:8765 on the same computer. Choose **Load Demo Investigation**. Each click creates a separate synthetic case. Stop the server with Ctrl+C. For another port, run `python app.py 8766` and open that port. The offline interface uses Python's standard library and includes all 11 workspace sections.

## Presentation walkthrough
1. In Evidence Manager, show the two source systems, filenames and matching SHA-256 hashes.
2. Open Investigator Review. Select a high-priority auth record. Read its observed account, failed status and test IP. Show the 40-point indicator match, 15-point frequency rule and 15-point gateway corroboration. Use the cited filename and one-based record to locate the source.
3. In Incident Timeline, filter by severity or source. Compare the authentication and gateway timestamps. Timezone-aware records are normalized to UTC for ordering. Unknown-zone records retain local order in a separate group.
4. Save a decision and an examiner note. Show the entry in Chain of Custody. Export the investigation from Report Centre.
5. To import your own authorized data, create a case in Case Management and use Evidence Manager. Specify the originating system. Re-run analysis from Automated Analysis.

## Optional Streamlit, charts and ML
On a machine with package-index access, use a Python virtual environment (Python 3.12 is a practical choice).
```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m streamlit run streamlit_app.py
```
Open the local URL printed by Streamlit. The investigation tab embeds the local workspace. Interactive charts uses pandas and Plotly. Run anomaly detection from the workspace to fit scikit-learn Isolation Forest to account-minute groups. It uses event count, failure count and connection count, 100 trees, seed 16 and automatic contamination threshold. Negative decision-function values are unusual. At least 24 groups and two distinct feature vectors are required. Results are advisory and separate from priority scoring. ReportLab is used when installed. The offline PDF exporter supports Western European characters and substitutes unsupported glyphs. JSON keeps Unicode intact.

## Problem and approach
Investigators need to decide which records deserve attention across several evidence exports. FORENSIQ stores a case, verifies its evidence, applies documented rules and links every finding to its source. SQLite persists cases, uploaded bytes, extracted records, decisions and audit history in cases.sqlite3 beside the app. FORENSIQ_DB can specify another database path.

## Input schema
Files are limited to 8 MiB and structured files to 5,000 records each. CSV uses a header; JSON uses an array of objects. Use UTF-8 and single-line strings (up to 1,024 characters). CSV record 1 means the first data row after the header. JSON record 1 means the first array element. Extra columns are ignored in analysis and preserved in the stored bytes.

| Field | Meaning |
|---|---|
| timestamp | ISO 8601 date and time. Include Z or offset when known. |
| event_type | auth, network, or startup_entry |
| username, status | Auth requires both. Status is success or failed. |
| ip, domain | Network requires at least one. IP must be valid if provided. |
| file_path | Required for startup_entry. |
| file_hash | Optional SHA-256 value of a referenced file, 64 hex digits. Distinct from the evidence container hash. |

```json
[{"timestamp":"2026-12-03T10:10:00Z","event_type":"network","ip":"203.0.113.42","domain":"beacon.example.test"}]
```
RAW/IMG inputs receive byte-level hashing and inventory only. No image mounting, deleted-file recovery, archive extraction or native registry parsing. Demo inputs are in demo_data and can be regenerated with python demo.py.

## Scoring
| Factor | Points | Required evidence |
|---|---:|---|
| IOC | 40 | Exact local synthetic IP, domain or referenced SHA-256 match. Domain case and trailing dot are normalized. |
| Persistence | 20 | Explicit startup_entry event. |
| Frequency | 15 | Five or more matching records within the same source file and calendar minute, grouped by account (fallback IP/domain), event type, status and time basis. |
| Location | 10 | Recorded path under /tmp/ or a Windows AppData/Local/Temp directory. |
| Corroboration | 15 | Same test IP and same UTC minute in different event types and distinct examiner-specified originating systems. |

Each factor is awarded once. High = 70–100, Medium = 40–69, Low = 0–39. Records without a supported factor remain unflagged in the timeline. Six related failed login records produce six traceable findings. Frequent retries or legitimate startup entries can trigger the rules. Review the evidence, case context and credibility of source labels before reaching a conclusion.

## Storage, safety and scope
Single-user localhost prototype. Analyze explicitly authorized exports. It performs no external lookups or file execution. Uploaded bytes are stored as a SQLite blob and filenames are display metadata. Imports, decisions and audit entries commit together. A rescan checks stored bytes and excludes mismatched evidence from findings. Matching hashes establish identity at the time measured. Local users with database access can edit the database; case data is unencrypted. RAW uploads receive format-by-extension inventory only. Preserve originals separately. Generating a report logs the action, without verifying what a recipient later does with the download.

## Testing
`python -m unittest discover -s tests -v` runs the core workflow tests. See TEST_RESULTS.md for executed results and validation limits. Sample_Report.pdf was generated by the application.

## Suggested team responsibilities
- Member 1 presents the interface, filters, finding review and timeline.
- Member 2 explains immutable inputs, schema validation, rule scoring and cross-source references.
- Member 3 demonstrates SQLite persistence, exports, audit trail and tests.

Future work could add signed audit logs, configurable baseline profiles and additional validated forensic export parsers.
