#!/usr/bin/env bash
# Organization structure, SCP (created, not yet attached), centralized organization CloudTrail.
source "$(dirname "$0")/lib.sh"

say "Move accounts into OUs"
move() { # account name ou
  local id=$1 ou; ou=$(ou_id "$2")
  local parent; parent=$(aws organizations list-parents --child-id "$id" --query 'Parents[0].Id' --output text)
  [ "$parent" = "$ou" ] || aws organizations move-account --account-id "$id" --source-parent-id "$parent" --destination-parent-id "$ou"
}
move "$LOG_ACCT" Security; move "$PROD_ACCT" Production; move "$DEV_ACCT" Development

say "Create the SCP (attached in step 02 so the before/after is visible)"
SCP_ID=$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='cap8-deny-terminate-and-stop-logging'].Id | [0]" --output text)
if [ "$SCP_ID" = "None" ]; then
  aws organizations create-policy --name cap8-deny-terminate-and-stop-logging --type SERVICE_CONTROL_POLICY \
    --description "Production OU: deny ec2:TerminateInstances and cloudtrail:StopLogging" \
    --content "file://$ROOT_DIR/policies/scp-production.json" --query 'Policy.PolicySummary.[Name,Id]' --output text
fi

say "Log archive account: central trail bucket"
( assume "$LOG_ACCT" logging
  deploy cap8-logging "$ROOT_DIR/templates/logging-account.yaml" \
    --parameter-overrides ManagementAccountId="$MGMT_ACCT" OrganizationId="$ORG_ID" )
BUCKET="cap8-org-trail-$LOG_ACCT"

say "Organization CloudTrail (all accounts, all regions) delivering to the log archive account"
aws organizations enable-aws-service-access --service-principal cloudtrail.amazonaws.com
if ! aws cloudtrail describe-trails --trail-name-list cap8-org-trail --query 'trailList[0].Name' --output text 2>/dev/null | grep -q cap8-org-trail; then
  aws cloudtrail create-trail --name cap8-org-trail --s3-bucket-name "$BUCKET" \
    --is-organization-trail --is-multi-region-trail --enable-log-file-validation >/dev/null
fi
aws cloudtrail start-logging --name cap8-org-trail
aws cloudtrail get-trail-status --name cap8-org-trail --query '{IsLogging:IsLogging,LatestDeliveryError:LatestDeliveryError}' --output table
aws cloudtrail describe-trails --trail-name-list cap8-org-trail \
  --query 'trailList[0].{Name:Name,Bucket:S3BucketName,Organization:IsOrganizationTrail,MultiRegion:IsMultiRegionTrail,Validation:LogFileValidationEnabled}' --output table
say "Org tree"
aws organizations list-accounts-for-parent --parent-id "$(ou_id Security)" --query 'Accounts[].[Name,Id]' --output text | sed 's/^/Security     /'
aws organizations list-accounts-for-parent --parent-id "$(ou_id Production)" --query 'Accounts[].[Name,Id]' --output text | sed 's/^/Production   /'
aws organizations list-accounts-for-parent --parent-id "$(ou_id Development)" --query 'Accounts[].[Name,Id]' --output text | sed 's/^/Development  /'
