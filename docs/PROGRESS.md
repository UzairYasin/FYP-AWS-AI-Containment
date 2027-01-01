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
    userAgent stripped before POST, IGNORED_PRINCIPAL_ARNS supported
  - Verified: `fyp_event` lines appearing in `/aws/lambda/fyp-forwarder` (latency ~1.8 s on GetRolePolicy);
    `ListUsers` arriving in `/aws/events/fyp-debug`
- [x] `agent/containment`: normalize, pseudonymize, dedupe, sessionize + tests (Uzair) — 2026-12-30

## In progress
- [ ] Generate 100+ latency events and run measure_latency.py (Bilal) — run generate_test_events.ps1 interactively
- [ ] Store HMAC secret in SSM: `aws ssm put-parameter --name /fyp/webhook-hmac-secret --type SecureString --value <secret> --profile fyp`
- [ ] Offline agent: single-event vs session-level on labelled data (Uzair)
- [ ] Literature matrix, 15+ sources (Sana)
- [ ] Run log + labelling rubric (Hafiz, Sana)

## Next
- Session 2: victim app + attacker-sim identity (victim.tf)
- Session 3: Enforcer Lambda (dry run)

## Blockers
- SSM parameter `/fyp/webhook-hmac-secret` not yet created — Forwarder will error on POST until it exists
- generate_test_events.ps1 requires interactive terminal (prompts for "sandbox" confirmation)
