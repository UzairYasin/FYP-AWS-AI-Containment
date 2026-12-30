# Progress

Phase 1 (Weeks 1–4): Foundations. Keep this file under ~40 lines; move old weeks to docs/archive/.

## Done
- Synopsis v2 approved
- [x] Sandbox AWS account + budget alerts (Bilal) — deployed 2026-12-28
- [x] CloudTrail → EventBridge pipeline deployed (Bilal) — 2026-12-28
  - Trail `fyp-trail`, bucket `fyp-containment-events-<account-id>` (force_destroy=false, no expiry)
  - EventBridge rule `fyp-suspicious-api-calls`: ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS,
    sources iam/sts/s3/lambda/secretsmanager, no eventName filter, AWSService excluded
  - Forwarder Lambda `fyp-forwarder`: HMAC-SHA256 auth (SSM `/fyp/webhook-hmac-secret`),
    userAgent stripped before POST, IGNORED_PRINCIPAL_ARNS supported, POST body `{"forwarder_received_at","event"}`
  - Verified: `fyp_event` lines in `/aws/lambda/fyp-forwarder` (latency ~2 s); `ListUsers` in debug log group
- [x] Victim app and test identities (Bilal) — deployed 2026-12-30
  - API Gateway HTTP API → `fyp-app-handler` Lambda → DynamoDB `fyp-app-orders`
  - S3 data bucket `fyp-app-data-<account-id>` (SSE, public access blocked, 2 seed records)
  - Secrets Manager `fyp/app/db-credentials` (fake value)
  - Roles under `/fyp-victim/` tagged `containment:eligible=true`:
    `fyp-app-handler-role`, `orders-worker`, `reports-worker`, `batch-runner`
  - IAM user `svc-archive` under `/fyp-victim/`, tagged, no keys
  - `fyp-app-processor` Lambda (C4 target, not under `/fyp-victim/`)
  - Trail updated: S3 object-level data events on data bucket + management events preserved
  - Verified with real output: assumed both worker roles; `AssumeRole`, `ListSecrets` (orders-worker S1),
    `ListUsers` (reports-worker N2) all in Forwarder log group (~2-3 s latency); `GetObject` on data bucket
    succeeded as orders-worker; management S3 events confirmed in trail S3 delivery (47 events in one file)
  - Could not verify: S3 object-level data events in trail S3 delivery (15-min lag; selector active going forward)

## In progress
- [ ] Generate 100+ latency events and run measure_latency.py — run generate_test_events.ps1 interactively
- [ ] Offline agent: single-event vs session-level on labelled data (Uzair)
- [ ] Literature matrix, 15+ sources (Sana)
- [ ] Run log + labelling rubric (Hafiz, Sana)

## Next
- Session 3: Enforcer Lambda (dry run)

## Blockers
- None
