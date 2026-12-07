#!/usr/bin/env bash
# Prove the SCP overrides local administrator permissions. Run after 01_org.sh.
source "$(dirname "$0")/lib.sh"
SCP_ID=$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='cap8-deny-terminate-and-stop-logging'].Id | [0]" --output text)
PROD_OU=$(ou_id Production)

try() { ( assume "$PROD_ACCT" scp
  echo "caller: $(aws sts get-caller-identity --query Arn --output text)"
  echo "attached policies: $(aws iam list-attached-role-policies --role-name OrganizationAccountAccessRole --query 'AttachedPolicies[].PolicyName' --output text)"
  INST=$(aws ec2 describe-instances --filters Name=tag:IsolationTarget,Values=true Name=instance-state-name,Values=running --query 'Reservations[0].Instances[0].InstanceId' --output text)
  [ "$INST" = None ] && INST=i-0aaaabbbbccccdddd
  echo "\$ aws ec2 terminate-instances --instance-ids $INST --dry-run"; aws ec2 terminate-instances --instance-ids $INST --dry-run 2>&1 | sed 's/^/  /' || true
  echo "\$ aws cloudtrail stop-logging"; aws cloudtrail stop-logging --name arn:aws:cloudtrail:us-east-1:$PROD_ACCT:trail/none 2>&1 | sed 's/^/  /' || true ); }

say "BEFORE: SCP not attached. The administrator role is allowed to try both actions"
aws organizations detach-policy --policy-id "$SCP_ID" --target-id "$PROD_OU" 2>/dev/null || true
sleep 15; try
say "Attach the SCP to the Production OU"
aws organizations attach-policy --policy-id "$SCP_ID" --target-id "$PROD_OU"
aws organizations list-policies-for-target --target-id "$PROD_OU" --filter SERVICE_CONTROL_POLICY --query 'Policies[].Name' --output text
sleep 30
say "AFTER: same administrator role, same calls"
try
