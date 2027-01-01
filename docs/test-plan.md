# Test plan v1 (Sprint 2)

## Scope
The log normalizer, sessionizer and labelling scripts. The agent and GuardDuty are not in this sprint.

## Levels
| Level | What | How |
|---|---|---|
| Unit | Duplicates, order, digest files, session splitting, filtering, pseudonyms | `pytest` with invented data |
| Data | The 10 recorded runs each map to one session | `check_labels.py` and a second reviewer |
| Sandbox | Attack and normal-activity scripts | Run in S2-03, recorded in `docs/run-log.csv` |

## Pass criteria
All tests pass, every run has exactly one labelled session, and no session needs review.

## Metrics for when the agent exists (not measured yet)
| Metric | Definition |
|---|---|
| Miss rate | Attack sessions judged benign / all attack sessions |
| False positive rate | Benign sessions judged compromised / all benign sessions |
| Time to detect | First attack event to the agent's verdict |
| Time to containment | First attack call to the first AccessDenied caused by the Enforcer |

## Not tested yet
Agent verdicts, guardrail, enforcer, GuardDuty comparison, webhook `.jsonl` input, prompt injection.
Only three normal runs exist, too few for a reliable false positive rate.
