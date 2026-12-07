"""Validate a GuardDuty finding delivered by EventBridge and normalise it for the rest of the workflow."""
import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

MIN_SEVERITY = 7.0


def lambda_handler(event, _context):
    if event.get("source") != "aws.guardduty" or event.get("detail-type") != "GuardDuty Finding":
        raise ValueError("not a GuardDuty finding event")
    detail = event.get("detail") or {}
    for key in ("id", "type", "severity", "accountId"):
        if key not in detail:
            raise ValueError(f"finding is missing '{key}'")

    severity = float(detail["severity"])
    instance_id = ((detail.get("resource") or {}).get("instanceDetails") or {}).get("instanceId")
    sample = bool(((detail.get("service") or {}).get("additionalInfo") or {}).get("sample"))

    result = {
        "valid": severity >= MIN_SEVERITY,
        "findingId": detail["id"],
        "type": detail["type"],
        "severity": severity,
        "accountId": detail["accountId"],
        "region": event.get("region"),
        "instanceId": instance_id,
        "sample": sample,
        "title": detail.get("title", ""),
    }
    logger.info(json.dumps({"action": "validate", **result}))
    return result
