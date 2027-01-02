# Baseline rule B2 (proposal)

## Purpose
A fixed rule with no AI, to show what the agent adds. **We had already seen our own scenarios when this rule was written**, so it is not an independent baseline.

## Rule
Flag a worker role on its first successful call to any trigger. One event is enough.

```python
TRIGGERS = {("iam.amazonaws.com", "CreateAccessKey"),
            ("iam.amazonaws.com", "UpdateAssumeRolePolicy"),
            ("s3.amazonaws.com", "PutBucketPolicy"),
            ("lambda.amazonaws.com", "AddPermission"),
            ("lambda.amazonaws.com", "AddPermission20150331v2")}

def check(event):
    user = event.get("userIdentity") or {}
    role = ((user.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")
    if user.get("type") != "AssumedRole" or role not in {"orders-worker", "reports-worker"}:
        return None
    if event.get("errorCode"):  # failed calls do not count
        return None
    if (event["eventSource"], event["eventName"]) in TRIGGERS:
        return ("compromised", role)  # caller ignores repeats while a Deny is active
```

CloudTrail logs `AddPermission` as `AddPermission20150331v2` ([AWS](https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html)), as do our recordings. Matching only the short name would miss C4.

## Scope
The two worker roles only. Never admin, break-glass or Enforcer identities.

## Action
Ask the shared Enforcer for the same temporary Deny as the other arms. It targets the role that made the call, not the resource it changed.

## Reason for each trigger
| Trigger | Why it matters | Source |
|---|---|---|
| CreateAccessKey | Creates a new long-term credential; MITRE names this call | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| UpdateAssumeRolePolicy | Changes who can assume a role | [AWS](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAssumeRolePolicy.html); MITRE: source needed |
| PutBucketPolicy | Can share data outside the account; MITRE's detection notes list S3 bucket policy updates | [T1537](https://attack.mitre.org/techniques/T1537/), [AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html) |
| AddPermission | Lets another principal or account use a function | [AWS](https://docs.aws.amazon.com/lambda/latest/api/API_AddPermission.html); MITRE: source needed |

## Expected behaviour
On our current data we expect it to flag 6 of 7 attacks (not S1, which only reads secrets) and none of the 3 normal runs. **This is a prediction, not a measured result.**

**Why this is a problem:** our normal runs never use these actions, so the rule cannot raise a false alarm. The agent could only win by catching S1. The benchmark cannot yet show whether the agent is better.

**Recommendation:** add normal scenarios that use the triggers legitimately. The rule should wrongly flag both of these:
- A deployment that calls AddPermission so an AWS service can invoke a function.
- A routine key rotation, which [starts by creating a second key](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html).

`reports-worker` would first need these permissions in `infra/victim.tf`.

## Known limits
- It cannot tell legitimate use from abuse, and ignores request details such as outside accounts.
- It misses read-only attacks and any route outside these four actions.
- It acts after the call succeeds. The new key or policy stays in place.

## Open questions
1. Does the team accept these triggers, and when is the rule frozen?
2. Should failed trigger calls count?
3. Should it also check for outside accounts, or count secret reads to catch S1? Both would be chosen after seeing our scenarios.
4. What is the exact Deny, and how long does it last? The Enforcer is not built.
5. Which MITRE techniques fit UpdateAssumeRolePolicy and AddPermission?
