from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import time

from fastapi import FastAPI, HTTPException, Header, Request

SECRET = os.environ["WEBHOOK_HMAC_SECRET"]
MAX_SKEW_SECONDS = 300
MAX_BODY_BYTES = 1_100_000
OUT_FILE = Path(os.environ.get("EVENTS_FILE", "data/raw/webhook-events.jsonl"))

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
seen_event_ids: set[str] = set()

@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}

@app.post("/v1/events", status_code=202)
async def receive_event(
    request: Request,
    x_fyp_timestamp: str = Header(),
    x_fyp_signature: str = Header()
) -> dict[str, str]:
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(413, "body too large")
    
    #checking signature on raw bytes before parsing
    expected = "v1=" + hmac.new(
        SECRET.encode(), 
        x_fyp_timestamp.encode() + b"." + body, 
        hashlib.sha256
        ).hexdigest()
    
    if not hmac.compare_digest(expected.encode(), x_fyp_signature.encode()):
        raise HTTPException(401, "bad signature")
    
    
    if abs(time.time() - int(x_fyp_timestamp)) > MAX_SKEW_SECONDS:
        raise HTTPException(401, "stale timestamp")
    
    payload = json.loads(body)
    detail = payload["event"]["detail"]
    event_id = detail["eventID"]
    
    if event_id in seen_event_ids:
        return {"status": "duplicate"}
    
    payload["webhook_received_at"] = datetime.now(timezone.utc).isoformat()
    
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    
    with OUT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload) + "\n")
        
    seen_event_ids.add(event_id)
    
    print(f"accepted {detail['eventSource']!r} {detail['eventName']!r} {event_id!r}")
    
    return {"status": "accepted"}