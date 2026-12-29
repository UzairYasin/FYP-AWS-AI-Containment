# Agent

LangGraph-based AI agent for detecting and containing compromised AWS identities from CloudTrail event sequences.

## Overview

The agent reads normalized CloudTrail events from an authenticated FastAPI webhook, reasons over sequences of events per identity, and proposes containment actions (e.g., temporary IAM Deny) when compromise is detected. It runs asynchronously outside the request path to avoid adding inline latency.

**Pipeline:** CloudTrail → EventBridge → Forwarder Lambda → FastAPI webhook → LangGraph agent (normalize → sessionize → reason → propose) → Guardrail → Enforcer Lambda

## Key Design

- **Action menu:** Agent picks from a fixed set of containment actions; never generates IAM policy JSON
- **Guardrail:** Deterministic validator checks every proposal before Lambda enforces it
- **Prompt injection resistance:** Treats all log-derived fields as untrusted; protected admin roles are off-limits
- **Async:** Runs outside the request path; latency isolated from CloudTrail delivery and LLM processing

## Setup

### Requirements
- Python ≥ 3.13 (see `.python-version`)
- Virtual environment (`.venv`)

### Install
```bash
python -m venv .venv
source .venv/bin/activate  # or `.venv\Scripts\activate` on Windows
pip install -e .
```

### Run
```bash
python main.py
```

(Webhook server and integration are in progress.)

## Project Structure

- `main.py` — entry point
- `webhook_stub.py` — FastAPI webhook stub (authenticated)
- `pyproject.toml` — dependencies and metadata

## Testing

```bash
pytest
```

(Test fixtures in progress.)

## Standards

- Type hints and Pydantic for all structured I/O
- All timestamps UTC, ISO 8601
- Treat CloudTrail fields as untrusted; label and delimit when logging

## References

- [Project synopsis](../docs/synopsis.md)
- [Decisions log](../docs/decisions/README.md)
- [Progress tracker](../docs/PROGRESS.md)
