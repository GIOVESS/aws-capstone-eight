#!/usr/bin/env bash
# Scenario 1: misconfigured S3 bucket. Config detects it, SSM Automation fixes it, Security Hub shows then clears the finding.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" scn1
  B="cap8-scn1-$PROD_ACCT-$(date +%s)"
  state() {
    echo "  bucket encryption : $(aws s3api get-bucket-encryption --bucket "$B" --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.[SSEAlgorithm,KMSMasterKeyID]' --output text 2>&1 | tr '\t' ' ')"
    for r in s3-bucket-server-side-encryption-enabled s3-default-encryption-kms; do
      echo "  config rule $r : $(aws configservice get-compliance-details-by-resource --resource-type AWS::S3::Bucket --resource-id "$B" --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='$r'].ComplianceType | [0]" --output text)"
    done
    echo "  security hub      : $(aws securityhub get-findings --filters "{\"ResourceId\":[{\"Value\":\"arn:aws:s3:::$B\",\"Comparison\":\"EQUALS\"}],\"ComplianceStatus\":[{\"Value\":\"FAILED\",\"Comparison\":\"EQUALS\"}]}" --query 'Findings[].[Title,Compliance.Status,Severity.Label]' --output text | tr '\t' ' ' | head -3)"
  }
  say "Create bucket $B (S3 default: SSE-S3, not the required KMS CMK)"
  aws s3api create-bucket --bucket "$B" >/dev/null
  aws s3api put-public-access-block --bucket "$B" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  say "State right after creation"; state
  for i in $(seq 1 45); do
    alg=$(aws s3api get-bucket-encryption --bucket "$B" --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' --output text)
    [ "$alg" = "aws:kms" ] && break
    [ $i -eq 6 ] && aws configservice start-config-rules-evaluation --config-rule-names s3-default-encryption-kms s3-bucket-server-side-encryption-enabled >/dev/null 2>&1 || true
    sleep 20
  done
  say "Remediation executions"
  aws configservice describe-remediation-execution-status --config-rule-name s3-default-encryption-kms \
    --query "RemediationExecutionStatuses[?ResourceKey.ResourceId=='$B'].[State,InvocationTime]" --output text
  say "State after remediation"; state
  echo "$B" > /tmp/cap8_scn1_bucket )
