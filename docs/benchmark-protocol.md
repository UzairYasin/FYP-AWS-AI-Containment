# Benchmark protocol (draft)

## Purpose
Compare ways to detect a compromised AWS identity and contain it with a temporary IAM Deny. No arm has been evaluated yet.

## Research questions
- **RQ1:** Does reasoning over a whole session reduce false positives and misses, compared with single events and a static rule?
- **RQ2:** How do detection and containment times compare with GuardDuty and static rules?
- **RQ3:** Can guardrails keep the agent safe when log content is adversarial? (Separate injection tests.)

## Arms
| Arm | Detection | Status |
|---|---|---|
| B0 | None, static IAM only | Defined in the synopsis |
| B1 | GuardDuty | Deferred: not available on our AWS plan |
| B2 | Static rule, no AI | Proposed in [baseline-rule.md](baseline-rule.md) |
| B3 | Our agent, whole session | Not built |
| Candidate | Our agent, single event | Not decided |

## Scenarios
| Single attacks | Attack chains | Normal activity |
|---|---|---|
| S1: GetSecretValue, many times | C1: ListSecrets, GetSecretValue, CreateAccessKey | N1: GetFunction, UpdateFunctionCode |
| S2: CreateAccessKey | C2: ListRoles, GetRole, UpdateAssumeRolePolicy | N2: ListUsers, ListRoles, ListPolicies |
| S3: PutBucketPolicy | C3: ListBuckets, ListObjects, GetObject, GetBucketPolicy, PutBucketPolicy | N3: ListObjects, GetObject |
| | C4: ListFunctions, AddPermission | |

Attacks run as `orders-worker`, normal activity as `reports-worker`. Current data: 1 run each, 10 labelled sessions (7 attack, 3 normal). Target: at least 5 runs each.

## Procedure
1. Fix the rule, prompt, model and session grouping.
2. Run each scenario in the sandbox, record it in `run-log.csv`, then build and label sessions.
3. Replay: give every arm the same recorded events and score the verdicts.
4. Live: run each arm with the real Enforcer, then undo all changes. Report every run.

## Metrics
From [test-plan.md](test-plan.md), with "agent's verdict" widened to "arm's verdict".

| Metric | Definition |
|---|---|
| Miss rate | Attack sessions judged benign / all attack sessions |
| False positive rate | Benign sessions judged compromised / all benign sessions |
| Time to detect | First attack event to the arm's verdict |
| Time to containment | First attack call to the first AccessDenied caused by the Enforcer |

Report replay and live timings separately. Replay blocks nothing, so it cannot measure containment time.

## Fairness rules
- Every arm that contains uses the same Enforcer and the same Deny.
- Labels come from the run log, never from agent output.
- Rules and prompts are fixed before the evaluation runs.

## Threats to validity
- **Few runs**, and **scripts written by us**, so results may not generalise.
- **Hidden tool names:** the agent sees stand-ins. A leak would reveal the answer.
- **Log delivery delay** adds to live timings.
- **Clock correction:** the laptop was 57 s behind. The offset is applied at labelling; `run-log.csv` is uncorrected.
- **One role per class:** the role alone can give away the label.
- **Baseline problem:** normal runs never use B2's trigger actions, so we cannot yet show the agent is better.
- **Session grouping:** labelling groups by role and access key. Decision 10 groups by role only, which merges our 10 runs into 5 sessions.

## Open questions
1. Do we add the single-event arm? RQ1 needs it.
2. Will B1 ever run? RQ2 needs it.
3. Which session grouping is final? `labels.csv` needs a rebuild: only 20 of 28 rows match the current script, and S1's `GetSecretValue` calls sit in an unlabelled session.
4. Is a miss a wrong verdict (test plan) or no containment before a timeout (synopsis)? What timeout?
5. Do we also report collateral damage, cost and variance, as the synopsis says?
6. Does human approval time count towards containment time?
