#!/usr/bin/env bash
# Deploy the prod platform: IAM governance, security core, application, then Security Hub and Inspector.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" platform
  CERT=$(aws acm list-certificates --includes keyTypes=RSA_2048,EC_prime256v1 --certificate-statuses ISSUED --query "CertificateSummaryList[?DomainName=='$DOMAIN'].CertificateArn | [0]" --output text)
  [ "$(aws acm describe-certificate --certificate-arn "$CERT" --query Certificate.Status --output text)" = ISSUED ] || { echo "certificate not ISSUED yet"; exit 1; }

  say "Stack 1/3: IAM governance (boundary, DevOpsEngineer, GitHub OIDC)"
  deploy cap8-iam "$ROOT_DIR/templates/prod-iam.yaml"
  say "Stack 2/3: security core (KMS, SNS, GuardDuty, Config, incident response)"
  deploy cap8-security "$ROOT_DIR/templates/prod-security.yaml" --parameter-overrides AlertEmail="$ALERT_EMAIL"
  say "Stack 3/3: application (ALB, EC2, WAF, HTTPS)"
  deploy cap8-app "$ROOT_DIR/templates/prod-app.yaml" --parameter-overrides CertificateArn="$CERT"

  say "Security Hub with Foundational Security Best Practices, GuardDuty and Inspector integrations"
  aws securityhub describe-hub >/dev/null 2>&1 || aws securityhub enable-security-hub --no-enable-default-standards
  aws securityhub batch-enable-standards --standards-subscription-requests \
    "StandardsArn=arn:aws:securityhub:$AWS_DEFAULT_REGION::standards/aws-foundational-security-best-practices/v/1.0.0" >/dev/null 2>&1 || true
  for p in guardduty inspector; do
    aws securityhub enable-import-findings-for-product --product-arn "arn:aws:securityhub:$AWS_DEFAULT_REGION::product/aws/$p" >/dev/null 2>&1 || true
  done
  aws inspector2 enable --account-ids "$PROD_ACCT" --resource-types EC2 >/dev/null
  aws cloudformation describe-stacks --stack-name cap8-app --query 'Stacks[0].Outputs' --output table
  aws cloudformation describe-stacks --stack-name cap8-iam --query 'Stacks[0].Outputs' --output table )
