#!/usr/bin/env bash
# Scenario 2: malicious network activity. GuardDuty sample finding -> EventBridge -> Step Functions -> Lambda -> SNS + S3 + isolation.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" scn2
  SM=$(aws cloudformation describe-stacks --stack-name cap8-security --query "Stacks[0].Outputs[?OutputKey=='StateMachineArn'].OutputValue | [0]" --output text)
  DET=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
  INST=$(aws ec2 describe-instances --filters Name=tag:IsolationTarget,Values=true Name=instance-state-name,Values=running --query 'Reservations[0].Instances[0].InstanceId' --output text)
  say "Instance before: $INST"
  aws ec2 describe-instances --instance-ids "$INST" --query 'Reservations[0].Instances[0].[SecurityGroups[].GroupName,Tags[?Key==`SecurityStatus`].Value|[0]]' --output text
  PREV=$(aws stepfunctions list-executions --state-machine-arn "$SM" --max-results 1 --query 'executions[0].executionArn' --output text)
  say "Generate GuardDuty sample finding (Backdoor:EC2/C&CActivity.B!DNS)"
  aws guardduty create-sample-findings --detector-id "$DET" --finding-types 'Backdoor:EC2/C&CActivity.B!DNS'
  for i in $(seq 1 30); do
    EX=$(aws stepfunctions list-executions --state-machine-arn "$SM" --max-results 1 --query 'executions[0].[executionArn,status]' --output text)
    case "$EX" in "$PREV"*) ;; *SUCCEEDED*|*FAILED*) break;; esac; sleep 10
  done
  ARN=$(echo "$EX" | cut -f1)
  say "Step Functions execution"
  aws stepfunctions describe-execution --execution-arn "$ARN" --query '{status:status,start:startDate,stop:stopDate}' --output table
  aws stepfunctions get-execution-history --execution-arn "$ARN" --query 'events[?contains(type,`StateEntered`)].stateEnteredEventDetails.name' --output text
  say "State outputs (validation, log, isolation) and SNS publish result"
  aws stepfunctions get-execution-history --execution-arn "$ARN" --max-results 200 --query 'events[?type==`TaskStateExited`].stateExitedEventDetails.[name,output]' --output text > /tmp/scn2_states.txt
  python3 - <<'PY'
import json
for line in open('/tmp/scn2_states.txt'):
    name, _, out = line.rstrip('\n').partition('\t')
    d = json.loads(out)
    if name == 'IsolateInstance':
        for k in ('validation', 'log', 'isolation'):
            r = d.get(k, {})
            print(k + ':', json.dumps(r.get('result', r) if isinstance(r, dict) else r))
    elif name == 'NotifySecurityTeam':
        print('sns publish:', json.dumps({'MessageId': d.get('MessageId')}))
PY
  say "Instance after: $INST"
  aws ec2 describe-instances --instance-ids "$INST" --query 'Reservations[0].Instances[0].[SecurityGroups[].GroupName,Tags[?starts_with(Key,`Isolat`)||Key==`SecurityStatus`].[Key,Value]]' --output text
  say "Evidence objects (SSE-KMS)"
  BK=cap8-ir-evidence-$PROD_ACCT
  aws s3 ls "s3://$BK/findings/" --recursive | tail -3
  KEY=$(aws s3api list-objects-v2 --bucket "$BK" --prefix findings/ --query 'sort_by(Contents,&LastModified)[-1].Key' --output text)
  aws s3api head-object --bucket "$BK" --key "$KEY" --query '{Encryption:ServerSideEncryption,KMS:SSEKMSKeyId}' --output table )
