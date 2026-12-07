#!/usr/bin/env bash
# Re-evaluate Config after remediation and show that the bucket is now compliant and the Security Hub finding is resolved.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" scn1b
  B=$(cat /tmp/cap8_scn1_bucket)
  aws configservice start-config-rules-evaluation --config-rule-names s3-default-encryption-kms s3-bucket-server-side-encryption-enabled >/dev/null 2>&1 || true
  for i in $(seq 1 12); do
    c=$(aws configservice get-compliance-details-by-resource --resource-type AWS::S3::Bucket --resource-id "$B" --query "EvaluationResults[?EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName=='s3-default-encryption-kms'].ComplianceType | [0]" --output text)
    [ "$c" = COMPLIANT ] && break; sleep 20
  done
  say "Bucket $B"
  aws configservice get-compliance-details-by-resource --resource-type AWS::S3::Bucket --resource-id "$B" --query 'EvaluationResults[].[EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName,ComplianceType]' --output text
  say "SSM Automation executions of cap8-EnforceS3KmsEncryption"
  aws ssm describe-automation-executions --filters Key=DocumentNamePrefix,Values=cap8-EnforceS3KmsEncryption --query 'AutomationExecutionMetadataList[0:3].[AutomationExecutionStatus,DocumentName,ExecutionStartTime]' --output text
  say "Security Hub findings for the bucket (workflow and compliance status)"
  aws securityhub get-findings --filters "{\"ResourceId\":[{\"Value\":\"arn:aws:s3:::$B\",\"Comparison\":\"EQUALS\"}]}" --query 'Findings[].[Title,Compliance.Status,Workflow.Status,RecordState]' --output text | head -5
  say "Config rules overall"
  aws configservice describe-compliance-by-config-rule --query 'ComplianceByConfigRules[].[ConfigRuleName,Compliance.ComplianceType]' --output text )
