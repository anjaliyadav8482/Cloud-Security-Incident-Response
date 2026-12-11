import json
import logging
import os

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2 = boto3.client(
    "ec2",
    region_name=os.environ.get("AWS_REGION", "ap-south-1")
)
# Only security groups approved for remediation
ALLOWED_SECURITY_GROUPS = {
    group_id.strip()
    for group_id in os.environ.get(
        "REMEDIATION_SECURITY_GROUPS", ""
    ).split(",")
    if group_id.strip()
}

PUBLIC_IPV4 = "0.0.0.0/0"
PUBLIC_IPV6 = "::/0"


def find_public_permissions(permissions):
    """Return only the public CIDR ranges in ingress permissions."""
    risky_permissions = []

    for permission in permissions:
        risky_ipv4 = [
            {"CidrIp": item["CidrIp"]}
            for item in permission.get("IpRanges", [])
            if item.get("CidrIp") == PUBLIC_IPV4
        ]

        risky_ipv6 = [
            {"CidrIpv6": item["CidrIpv6"]}
            for item in permission.get("Ipv6Ranges", [])
            if item.get("CidrIpv6") == PUBLIC_IPV6
        ]

        if risky_ipv4 or risky_ipv6:
            risky_permission = {
                "IpProtocol": permission["IpProtocol"]
            }

            if "FromPort" in permission:
                risky_permission["FromPort"] = permission["FromPort"]

            if "ToPort" in permission:
                risky_permission["ToPort"] = permission["ToPort"]

            if risky_ipv4:
                risky_permission["IpRanges"] = risky_ipv4

            if risky_ipv6:
                risky_permission["Ipv6Ranges"] = risky_ipv6

            risky_permissions.append(risky_permission)

    return risky_permissions


def remediate_security_group(group_id):
    """Remove public IPv4 and IPv6 ingress rules from an approved group."""

    if group_id not in ALLOWED_SECURITY_GROUPS:
        raise ValueError(
            "Security group is not in the approved remediation list."
        )

    response = ec2.describe_security_groups(
        GroupIds=[group_id]
    )

    groups = response.get("SecurityGroups", [])

    if not groups:
        raise ValueError("Security group was not found.")

    risky_permissions = find_public_permissions(
        groups[0].get("IpPermissions", [])
    )

    if not risky_permissions:
        return "No public ingress rules found."

    ec2.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=risky_permissions
    )

    logger.info(
        "Removed public ingress rules from security group %s",
        group_id
    )

    return "Public ingress rules removed successfully."


def lambda_handler(event, context):
    """AWS Lambda entry point."""

    try:
        detail = event.get("detail", {})

        if detail.get("eventSource") != "ec2.amazonaws.com":
            return {
                "statusCode": 200,
                "body": json.dumps({
                    "message": "Ignored: not an EC2 API event."
                })
            }

        if detail.get("eventName") != "AuthorizeSecurityGroupIngress":
            return {
                "statusCode": 200,
                "body": json.dumps({
                    "message": "Ignored: event is not monitored."
                })
            }

        request = detail.get("requestParameters", {}) or {}
        group_id = request.get("groupId")

        if not group_id:
            raise ValueError(
                "Could not identify the security group."
            )

        result = remediate_security_group(group_id)

        return {
            "statusCode": 200,
            "body": json.dumps({
                "message": result,
                "security_group": group_id
            })
        }

    except (ClientError, BotoCoreError, ValueError) as error:
        logger.exception("Security group remediation failed")

        return {
            "statusCode": 500,
            "body": json.dumps({
                "message": "Security group remediation failed.",
                "error": str(error)
            })
        }