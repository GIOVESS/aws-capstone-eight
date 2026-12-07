#!/usr/bin/env bash
# Encryption and edge evidence from the prod account: KMS rotation and policy, S3 metadata, ALB listeners, ACM certificate,
# Secrets Manager and log group encryption, WAF blocked requests from CloudWatch Logs, plus console deep links for screenshots.
source "$(dirname "$0")/lib.sh"
( assume "$PROD_ACCT" evid
  KEY=$(aws cloudformation describe-stacks --stack-name cap8-security --query "Stacks[0].Outputs[?OutputKey=='KmsKeyArn'].OutputValue | [0]" --output text)
  KID=${KEY##*/}
  say "KMS key $KID"
  aws kms describe-key --key-id "$KID" --query 'KeyMetadata.[KeyState,KeySpec,KeyManager,Description]' --output text
  echo "automatic rotation: $(aws kms get-key-rotation-status --key-id "$KID" --query '[KeyRotationEnabled,RotationPeriodInDays]' --output text)"
  echo "alias: $(aws kms list-aliases --key-id "$KID" --query 'Aliases[].AliasName' --output text)"
  say "KMS key policy"
  aws kms get-key-policy --key-id "$KID" --policy-name default --query Policy --output text | python3 -m json.tool
  say "S3 object metadata (evidence bucket)"
  BK=cap8-ir-evidence-$PROD_ACCT
  OBJ=$(aws s3api list-objects-v2 --bucket "$BK" --prefix findings/ --query 'sort_by(Contents,&LastModified)[-1].Key' --output text)
  aws s3api head-object --bucket "$BK" --key "$OBJ" --query '{Key:`'"$OBJ"'`,ServerSideEncryption:ServerSideEncryption,SSEKMSKeyId:SSEKMSKeyId,BucketKeyEnabled:BucketKeyEnabled}' --output json
  say "Other encrypted stores"
  echo "secret cap8/app-secret KmsKeyId: $(aws secretsmanager describe-secret --secret-id cap8/app-secret --query KmsKeyId --output text)"
  echo "log group WAF kms: $(aws logs describe-log-groups --log-group-name-prefix aws-waf-logs-cap8 --query 'logGroups[0].kmsKeyId' --output text)"
  echo "log group state machine kms: $(aws logs describe-log-groups --log-group-name-prefix /aws/vendedlogs/cap8-incident-response --query 'logGroups[0].kmsKeyId' --output text)"
  echo "lambda cap8-ir-log env KMS: $(aws lambda get-function-configuration --function-name cap8-ir-log --query KMSKeyArn --output text)"
  echo "EBS volumes: $(aws ec2 describe-volumes --filters Name=tag:aws:cloudformation:stack-name,Values=cap8-app --query 'Volumes[].[VolumeId,Encrypted,KmsKeyId]' --output text 2>/dev/null)"
  say "ALB listeners"
  LB=$(aws elbv2 describe-load-balancers --names cap8-alb --query 'LoadBalancers[0].LoadBalancerArn' --output text)
  aws elbv2 describe-listeners --load-balancer-arn "$LB" --query 'Listeners[].[Port,Protocol,SslPolicy,DefaultActions[0].Type,DefaultActions[0].RedirectConfig.[Protocol,Port,StatusCode]]' --output json
  CERT=$(aws elbv2 describe-listeners --load-balancer-arn "$LB" --query 'Listeners[?Port==`443`].Certificates[0].CertificateArn | [0]' --output text)
  say "ACM certificate"
  aws acm describe-certificate --certificate-arn "$CERT" --query 'Certificate.[DomainName,Status,Type,KeyAlgorithm,NotAfter,RenewalEligibility]' --output text
  say "WAF blocked requests from CloudWatch Logs (last 30 min)"
  aws logs filter-log-events --log-group-name aws-waf-logs-cap8 --start-time $(( ($(date +%s) - 1800) * 1000 )) --filter-pattern '{ $.action = "BLOCK" }' --max-items 400 --query 'events[].message' --output json 2>/dev/null \
   | python3 -c '
import sys, json, collections
msgs = json.load(sys.stdin)
c = collections.Counter(); ex = {}
for m in msgs:
    d = json.loads(m); r = d.get("terminatingRuleId"); c[r] += 1
    ex.setdefault(r, (d["httpRequest"]["uri"], d["httpRequest"].get("args"), d["httpRequest"]["clientIp"]))
for r, n in c.most_common(): print(f"{n:4d} BLOCK by {r}  e.g. uri={ex[r][0]} args={ex[r][1]!r} ip={ex[r][2]}")'
  say "Console deep links (open in the prod account)"
  echo "ALB listeners : https://us-east-1.console.aws.amazon.com/ec2/home?region=us-east-1#LoadBalancer:loadBalancerArn=$LB;tab=listeners"
  echo "KMS key       : https://us-east-1.console.aws.amazon.com/kms/home?region=us-east-1#/kms/keys/$KID"
  echo "Evidence obj  : https://us-east-1.console.aws.amazon.com/s3/object/$BK?region=us-east-1&prefix=$OBJ"
  echo "ACM           : https://us-east-1.console.aws.amazon.com/acm/home?region=us-east-1#/certificates/list" )
