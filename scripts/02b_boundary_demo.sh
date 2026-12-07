#!/usr/bin/env bash
# Prove the permission boundary on DevOpsEngineer blocks destructive S3 actions. Run after 03b_platform.sh.
source "$(dirname "$0")/lib.sh"
B="cap8-boundary-proof-$PROD_ACCT"

say "Role, boundary and attached policy"
( assume "$PROD_ACCT" admin
  aws iam get-role --role-name DevOpsEngineer --query 'Role.[RoleName,PermissionsBoundary.PermissionsBoundaryArn]' --output text
  aws iam list-attached-role-policies --role-name DevOpsEngineer --query 'AttachedPolicies[].PolicyName' --output text )

say "Act as DevOpsEngineer (PowerUserAccess + boundary)"
( assume "$PROD_ACCT" admin
  c=$(aws sts assume-role --role-arn "arn:aws:iam::$PROD_ACCT:role/DevOpsEngineer" --role-session-name cap8-devops \
      --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$c" | cut -f1) AWS_SECRET_ACCESS_KEY=$(echo "$c" | cut -f2) AWS_SESSION_TOKEN=$(echo "$c" | cut -f3)
  echo "caller: $(aws sts get-caller-identity --query Arn --output text)"
  run() { echo "\$ $*"; "$@" 2>&1 | sed 's/^/  /' || true; }
  run aws s3api create-bucket --bucket "$B"
  echo "hello" > /tmp/proof.txt
  run aws s3api put-object --bucket "$B" --key proof.txt --body /tmp/proof.txt
  run aws s3api delete-object --bucket "$B" --key proof.txt
  run aws s3api delete-bucket --bucket "$B"
  run aws iam delete-role-permissions-boundary --role-name DevOpsEngineer )

say "Cleanup with the administrator role (boundary does not apply to it)"
( assume "$PROD_ACCT" admin
  aws s3 rm "s3://$B" --recursive >/dev/null 2>&1 || true
  aws s3api delete-bucket --bucket "$B" && echo "bucket $B removed by administrator" )
