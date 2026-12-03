# Architecture and data flow
The browser sends same-origin JSON requests to a loopback-only Python server. Streamlit can host the same workspace in a local iframe and add Plotly charts. Both launch modes use the same SQLite case store and analysis code.

1. app.py receives case fields or uploaded bytes. database.py opens a transaction, generates a case or evidence ID and records the examiner.
2. evidence.py validates the declared type and size, calculates the import digest and parses immutable CSV or JSON bytes. RAW/IMG skip structured parsing. database.py stores the bytes, source metadata and parsed records, then hashes the stored bytes.
3. analysis.py orders verified records, groups activity by source and minute, checks demo_data/iocs.json and builds source-linked findings. A time-zone-aware shared minute, test IP, distinct source labels and different event categories are required for corroboration.
4. database.snapshot produces the common case view and joins persistent reviews by stable evidence ID and record ordinal. The interface, charts and all report formats use that view. Mismatched files remain visible in inventory and are excluded from analysis.
5. anomaly_detection.py optionally derives account-minute features and fits Isolation Forest. ML output stays separate from rules and review decisions.
6. reports.py serializes the same records into structured JSON, flat CSV or a paginated PDF. Report generation and examiner actions are recorded in the audit table.

SQLite tables: cases (metadata), evidence (immutable input blob plus metadata and parsed rows), reviews (case and finding ID, status, notes), audit (ordered actions). Repeated scans recompute findings and preserve review keys. Identical bytes cannot be imported twice into the same case.
