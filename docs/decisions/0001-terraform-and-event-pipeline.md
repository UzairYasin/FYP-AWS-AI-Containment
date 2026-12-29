# 0001: Terraform for infrastructure; EventBridge pre-filter feeding a forwarder Lambda

- Date: 2026-12-19
- Owner: Bilal
- Status: proposed

## Context
Phase 1 needs a reproducible sandbox and a CloudTrail -> EventBridge pipeline. The decision log listed "Terraform vs CDK" as pending.

## Options considered
1. Terraform (HCL, team has a learning resource for it, plain `plan`/`apply`).
2. AWS CDK (Python or TypeScript, more code, extra bootstrap step).

## Decision
Terraform, single sandbox account, single region (us-east-1). The EventBridge rule skips AWS-service callers (`userIdentity.type` is not `AWSService`) so our own Lambda cannot trigger a feedback loop. The forwarder logs one JSON line per event for latency measurement and only POSTs to the webhook when `webhook_url` is set.

## Consequences
Easier: one `terraform apply` rebuilds the pipeline; `terraform destroy` removes it. Harder: Terraform state must never be committed (already in .gitignore). To verify: whether EventBridge delivers read-only events such as GetSecretValue. If not, those events come only from the S3 copy.
