#!/usr/bin/env bash
# Redeploy only the IAM governance stack in the prod account.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" iam
  deploy cap8-iam "$ROOT_DIR/templates/prod-iam.yaml"
  aws iam get-role --role-name cap8-github-deploy --query 'Role.AssumeRolePolicyDocument' --output json )
