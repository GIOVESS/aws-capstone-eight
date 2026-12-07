#!/usr/bin/env bash
# Remove everything cap8 created in the prod account and the trail. Member accounts are kept (closing them is a 90 day process).
source "$(dirname "$0")/lib.sh"
SCP_ID=$(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query "Policies[?Name=='cap8-deny-terminate-and-stop-logging'].Id | [0]" --output text)
say "Detach the SCP so CloudFormation can terminate the instance"
[ "$SCP_ID" = None ] || aws organizations detach-policy --policy-id "$SCP_ID" --target-id "$(ou_id Production)" 2>/dev/null || true
sleep 20
( assume "$PROD_ACCT" teardown
  for b in $(aws s3api list-buckets --query "Buckets[?starts_with(Name,'cap8-')].Name" --output text); do
    aws s3api delete-bucket-policy --bucket "$b" 2>/dev/null || true
    aws s3 rm "s3://$b" --recursive --quiet 2>/dev/null || true
    aws s3api list-object-versions --bucket "$b" --query '[Versions,DeleteMarkers][][].{Key:Key,VersionId:VersionId}' --output json 2>/dev/null \
      | python3 -c 'import sys,json,subprocess
b=sys.argv[1]
for o in json.load(sys.stdin) or []:
    subprocess.run(["aws","s3api","delete-object","--bucket",b,"--key",o["Key"],"--version-id",o["VersionId"]],stdout=subprocess.DEVNULL)' "$b" || true
  done
  for s in cap8-deploy-demo cap8-app cap8-security cap8-iam; do
    aws cloudformation delete-stack --stack-name $s && aws cloudformation wait stack-delete-complete --stack-name $s || echo "check $s"
  done
  aws securityhub disable-security-hub 2>/dev/null || true
  aws inspector2 disable --account-ids "$PROD_ACCT" --resource-types EC2 >/dev/null 2>&1 || true
  aws acm delete-certificate --certificate-arn "$(aws acm list-certificates --includes keyTypes=RSA_2048,EC_prime256v1 --query "CertificateSummaryList[?DomainName=='$DOMAIN'].CertificateArn | [0]" --output text)" 2>/dev/null || true
  for b in $(aws s3api list-buckets --query "Buckets[?starts_with(Name,'cap8-')].Name" --output text); do aws s3 rb "s3://$b" --force 2>/dev/null || true; done )
aws cloudtrail stop-logging --name cap8-org-trail 2>/dev/null || true
aws cloudtrail delete-trail --name cap8-org-trail 2>/dev/null || true
( assume "$LOG_ACCT" teardown; aws cloudformation delete-stack --stack-name cap8-logging; aws cloudformation wait stack-delete-complete --stack-name cap8-logging || true )
say "Done. Remove the cap8 CNAME records at the DNS provider."
