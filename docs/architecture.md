# Sentinel SOC Lite architecture

Authentication events -> bounded validation -> UTC normalization -> event persistence -> deterministic detection -> evidence-bearing alerts -> incident triage -> analyst disposition.

- src/log_parser.py: bounded parser for the legacy sample format.
- src/detector.py: single-source rules, shared by the CLI and the API.
- src/engine.py: adds password-spraying and distributed-brute-force rules for the API. Each rule uses a sliding window, so cost grows linearly with events.
- src/api.py: FastAPI ingestion, summary, alert and incident endpoints.
- src/models.py: SQLAlchemy event, alert and incident persistence.
- frontend/: React triage dashboard.

Legacy timestamps have no timezone field and are explicitly interpreted as UTC. API ingestion requires an explicit timezone offset.

This is an educational defensive analytics project, not a production SIEM. No automatic blocking or account disabling is performed. The API uses one shared key; production use requires per-user authentication, authorization, migrations, retention, TLS, secrets management, rate limiting and audit controls.
