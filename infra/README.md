# infra: AWS sandbox pipeline (Sprint 1)

Terraform for the Phase 1 pipeline:

    CloudTrail -> EventBridge (pre-filter rule) -> Forwarder Lambda -> (FastAPI webhook, later)
                                              \-> debug log group
    CloudTrail -> S3 (full event copy for replay and ground truth)

| Sprint item | Files |
|---|---|
| S1-1 sandbox + Terraform baseline | `providers.tf`, `variables.tf`, `budgets.tf`, `outputs.tf` |
| S1-2 EventBridge rule + pre-filter | `events.tf` |
| S1-3 Forwarder Lambda | `forwarder.tf`, `forwarder/handler.py` |
| S1-4 S3 copy of events | `storage.tf` |
| S1-5 latency measurement | `scripts/measure_latency.py`, `../docs/latency.csv` |

Not included yet (later sprints): Enforcer Lambda, victim app, GuardDuty, the FastAPI webhook.

## Safety
Sandbox account only. Never commit `terraform.tfvars`, state files or credentials (all gitignored).

## Deploy
1. Create the sandbox account, secure root with MFA, create an admin IAM user, and run
   `aws configure --profile fyp`.
2. Check you are in the sandbox: `aws sts get-caller-identity --profile fyp`.
3. ```
   cd infra
   cp terraform.tfvars.example terraform.tfvars   # set sandbox_account_id and alert_email
   terraform init
   terraform plan
   terraform apply
   ```

## Verify (S1-2 / S1-3)
```
.\scripts\generate_test_events.ps1 -Cycles 3 -Profile fyp
```
Wait 5 to 10 minutes. Matching events should appear in the CloudWatch log groups
`/aws/events/fyp-debug` and `/aws/lambda/fyp-forwarder` (each Lambda line contains `fyp_event`).

If nothing appears: rule enabled? Console region is us-east-1? Log group starts with `/aws/events/`?

## Measure latency (S1-5)
```
pip install boto3
python infra/scripts/measure_latency.py --since-minutes 120
```
Appends new events to `docs/latency.csv` (no duplicates on re-run) and prints n, min, median, p95, max.
The plan asks for 100+ events: run `.\scripts\generate_test_events.ps1 -Cycles 50 -Profile fyp` twice (each cycle makes two matching events).
`docs/run-log.csv` is a different file (attack ground truth). Do not mix them.

## Open finding to record
Test whether `GetSecretValue` (a read-only call) reaches EventBridge. As far as I know it does not.
If it is missing here, those events are only available from the S3 copy. Write the result in `docs/decisions/`.

## Tear down
`terraform destroy` removes everything, including the bucket contents (sandbox only).

## Tests and CI
`python -m pytest infra -q` runs the forwarder and latency-script tests. `.github/workflows/ci.yml`
runs them plus `terraform fmt -check` and `terraform validate` on every PR.
