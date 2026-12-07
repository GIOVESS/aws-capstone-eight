#!/usr/bin/env bash
# Shared helpers. Source this file; do not run it. Run everything from the management account (CloudShell).
set -euo pipefail
export AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
export DOMAIN=cap8.giovannibwayo.site
export GH_REPO=GIOVESS/aws-capstone-eight
export ALERT_EMAIL="${ALERT_EMAIL:-bwayogiovanni@gmail.com}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ROOT_DIR

say() { printf '\n[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }

MGMT_ACCT=$(aws sts get-caller-identity --query Account --output text)
acct() { aws organizations list-accounts --query "Accounts[?Name=='$1'].Id | [0]" --output text; }
LOG_ACCT=$(acct cap8-logarchive); PROD_ACCT=$(acct cap8-prod); DEV_ACCT=$(acct cap8-dev)
ORG_ID=$(aws organizations describe-organization --query Organization.Id --output text)
ou_id() { aws organizations list-organizational-units-for-parent --parent-id "$(aws organizations list-roots --query 'Roots[0].Id' --output text)" --query "OrganizationalUnits[?Name=='$1'].Id | [0]" --output text; }
export MGMT_ACCT LOG_ACCT PROD_ACCT DEV_ACCT ORG_ID

# assume ACCOUNT_ID -> exports temporary credentials for OrganizationAccountAccessRole. Call inside a ( ) subshell.
assume() {
  local c
  c=$(aws sts assume-role --role-arn "arn:aws:iam::$1:role/OrganizationAccountAccessRole" \
      --role-session-name "cap8-${2:-ops}" --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  export AWS_ACCESS_KEY_ID=$(echo "$c" | cut -f1) AWS_SECRET_ACCESS_KEY=$(echo "$c" | cut -f2) AWS_SESSION_TOKEN=$(echo "$c" | cut -f3)
}

# deploy STACK TEMPLATE [extra deploy args]: package local code, then deploy, in the current account
deploy() {
  local stack=$1 tpl=$2; shift 2
  local acct bucket
  acct=$(aws sts get-caller-identity --query Account --output text)
  bucket="cap8-artifacts-$acct"
  aws s3api head-bucket --bucket "$bucket" 2>/dev/null || aws s3 mb "s3://$bucket" >/dev/null
  aws cloudformation package --template-file "$tpl" --s3-bucket "$bucket" --output-template-file "/tmp/$stack.yaml" >/dev/null
  aws cloudformation deploy --stack-name "$stack" --template-file "/tmp/$stack.yaml" \
    --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset "$@"
}
