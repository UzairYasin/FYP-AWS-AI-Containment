# Progress

Tasks, owners and status live on the GitHub project board. This file is a short snapshot; keep it to 10 lines.

- **Phase:** 1 (Weeks 1–4), Foundations
- **Done:** sandbox account, CloudTrail → EventBridge → Forwarder pipeline, `agent/containment` (normalize, pseudonymize, dedupe, sessionize)
- **Now:** latency baseline (100+ events), offline agent, literature matrix, run log + labelling rubric
- **Next:** victim app + attacker-sim identity (`victim.tf`), then Enforcer Lambda (dry run)
- **Blocker:** SSM parameter `/fyp/webhook-hmac-secret` not created; Forwarder POSTs fail until it exists
