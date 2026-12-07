"""Write the full finding to the evidence bucket (SSE-KMS) for audit."""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)
s3 = boto3.client("s3")


def lambda_handler(event, _context):
    finding_id = event["validation"]["result"]["findingId"]
    now = datetime.now(timezone.utc)
    key = f"findings/{now:%Y/%m/%d}/{finding_id}.json"
    body = {"receivedAt": now.isoformat(), "event": event["event"]}
    s3.put_object(
        Bucket=os.environ["EVIDENCE_BUCKET"],
        Key=key,
        Body=json.dumps(body, default=str).encode(),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=os.environ["KMS_KEY_ARN"],
    )
    logger.info(json.dumps({"action": "log", "bucket": os.environ["EVIDENCE_BUCKET"], "key": key}))
    return {"bucket": os.environ["EVIDENCE_BUCKET"], "key": key}
