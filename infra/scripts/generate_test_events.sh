#!/usr/bin/env bash
# Creates and deletes throwaway IAM users/keys in the SANDBOX so the EventBridge
# rule has real events to match (CreateUser, CreateAccessKey). Usage:
#   ./generate_test_events.sh [cycles=10] [pause_seconds=20]
set -euo pipefail

PROFILE="${AWS_PROFILE:-fyp-sandbox}"
CYCLES="${1:-10}"
PAUSE="${2:-20}"

echo "Running as:"
aws sts get-caller-identity --profile "$PROFILE" --query Arn --output text
read -r -p "Is this the SANDBOX account? Type 'sandbox' to continue: " answer
[ "$answer" = "sandbox" ] || { echo "Aborted."; exit 1; }

user=""
cleanup() {
  if [ -n "$user" ]; then
    for key in $(aws iam list-access-keys --user-name "$user" --profile "$PROFILE" \
        --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null || true); do
      aws iam delete-access-key --user-name "$user" --access-key-id "$key" --profile "$PROFILE" || true
    done
    aws iam delete-user --user-name "$user" --profile "$PROFILE" 2>/dev/null || true
  fi
}
trap cleanup EXIT

for i in $(seq 1 "$CYCLES"); do
  user="fyp-test-user-$(date -u +%s)-$i"
  echo "[$(date -u +%FT%TZ)] cycle $i/$CYCLES: $user"
  aws iam create-user --user-name "$user" --profile "$PROFILE" > /dev/null
  aws iam create-access-key --user-name "$user" --profile "$PROFILE" > /dev/null
  cleanup
  user=""
  sleep "$PAUSE"
done
echo "Done. Wait about 5-10 minutes, then run: python infra/scripts/measure_latency.py"
