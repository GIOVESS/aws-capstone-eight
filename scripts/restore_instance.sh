#!/usr/bin/env bash
# Undo the isolation of the demo instance (reads the previous groups from its tag).
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" restore
  read -r ID PREV < <(aws ec2 describe-instances --filters Name=tag:SecurityStatus,Values=isolated \
    --query 'Reservations[0].Instances[0].[InstanceId,Tags[?Key==`PreviousSecurityGroups`].Value|[0]]' --output text)
  aws ec2 modify-instance-attribute --instance-id "$ID" --groups ${PREV//,/ }
  aws ec2 delete-tags --resources "$ID" --tags Key=SecurityStatus Key=IsolatedByFinding Key=PreviousSecurityGroups
  echo "restored $ID to $PREV" )
