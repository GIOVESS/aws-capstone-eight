#!/usr/bin/env bash
# Request the public ACM certificate in the prod account and print the DNS validation record.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" cert
  ARN=$(aws acm list-certificates --includes keyTypes=RSA_2048,EC_prime256v1 --certificate-statuses ISSUED PENDING_VALIDATION FAILED --query "CertificateSummaryList[?DomainName=='$DOMAIN'].CertificateArn | [0]" --output text)
  if [ "$ARN" != "None" ] && [ "$(aws acm describe-certificate --certificate-arn "$ARN" --query Certificate.Status --output text)" = FAILED ]; then
    echo "previous certificate FAILED ($(aws acm describe-certificate --certificate-arn "$ARN" --query Certificate.FailureReason --output text)); requesting a new one"
    aws acm delete-certificate --certificate-arn "$ARN"; ARN=None
  fi
  if [ "$ARN" = "None" ]; then
    ARN=$(aws acm request-certificate --domain-name "$DOMAIN" --validation-method DNS --key-algorithm EC_prime256v1 --query CertificateArn --output text)
    sleep 8
  fi
  echo "CertificateArn=$ARN"
  aws acm describe-certificate --certificate-arn "$ARN" \
    --query 'Certificate.[Status,DomainValidationOptions[0].ResourceRecord.Name,DomainValidationOptions[0].ResourceRecord.Value]' --output text )
