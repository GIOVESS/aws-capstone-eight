"""Isolate an EC2 instance: swap its security groups for an empty quarantine group and tag it.

GuardDuty sample findings reference an instance id that does not exist. For those (and only those) the
function isolates the instance tagged IsolationTarget=true, so the whole path can be demonstrated safely.
"""
import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)
ec2 = boto3.client("ec2")

QUARANTINE_SG_NAME = "cap8-quarantine"


def _describe(instance_id):
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as err:
        if err.response["Error"]["Code"].startswith("InvalidInstanceID"):
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _find_target(finding):
    instance_id = finding.get("instanceId")
    if instance_id:
        inst = _describe(instance_id)
        if inst:
            return inst, "finding"
    if finding.get("sample"):
        res = ec2.describe_instances(Filters=[
            {"Name": "tag:IsolationTarget", "Values": ["true"]},
            {"Name": "instance-state-name", "Values": ["running", "pending"]},
        ])["Reservations"]
        for r in res:
            for inst in r["Instances"]:
                return inst, "sample-fallback"
    return None, None


def _quarantine_sg(vpc_id):
    found = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]},
        {"Name": "vpc-id", "Values": [vpc_id]},
    ])["SecurityGroups"]
    if found:
        return found[0]["GroupId"]
    sg = ec2.create_security_group(GroupName=QUARANTINE_SG_NAME, VpcId=vpc_id,
                                   Description="cap8 incident response quarantine: no ingress, no egress")
    sg_id = sg["GroupId"]
    ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    return sg_id


def lambda_handler(event, _context):
    finding = event["validation"]["result"]
    inst, source = _find_target(finding)
    if not inst:
        out = {"action": "none", "reason": "no instance to isolate", "instanceId": "n/a", "findingId": finding["findingId"]}
        logger.warning(json.dumps(out))
        return out

    instance_id = inst["InstanceId"]
    previous = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    if any(t["Key"] == "SecurityStatus" and t["Value"] == "isolated" for t in inst.get("Tags", [])):
        out = {"action": "already-isolated", "instanceId": instance_id}
        logger.info(json.dumps(out))
        return out

    sg_id = _quarantine_sg(inst["VpcId"])
    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[sg_id])
    ec2.create_tags(Resources=[instance_id], Tags=[
        {"Key": "SecurityStatus", "Value": "isolated"},
        {"Key": "IsolatedByFinding", "Value": finding["findingId"][:250]},
        {"Key": "PreviousSecurityGroups", "Value": ",".join(previous)[:250]},
    ])
    out = {"action": "isolated", "instanceId": instance_id, "targetSource": source,
           "quarantineGroup": sg_id, "previousGroups": previous, "findingId": finding["findingId"]}
    logger.info(json.dumps(out))
    return out
