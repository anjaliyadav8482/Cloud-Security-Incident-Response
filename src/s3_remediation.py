import json
import logging
import os

import boto3
from botocore.exceptions import ClientError, BotoCoreError

# Configure logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# AWS S3 client
s3 = boto3.client(
    "s3",
    region_name=os.environ.get("AWS_REGION", "ap-south-1")
)

# Only buckets explicitly approved for remediation
ALLOWED_BUCKETS = {
    name.strip()
    for name in os.environ.get("REMEDIATION_BUCKETS", "").split(",")
    if name.strip()
}

# CloudTrail events that may indicate a bucket exposure change
SUSPICIOUS_EVENTS = {
    "PutBucketAcl",
    "PutBucketPolicy",
    "PutBucketPublicAccessBlock"
}


def get_bucket_name(event):
    """Extract the bucket name from a CloudTrail event."""
    detail = event.get("detail", {})

    request = detail.get("requestParameters", {}) or {}
    bucket_name = request.get("bucketName")

    if not bucket_name:
        resources = detail.get("resources", []) or []
        for resource in resources:
            arn = resource.get("ARN", "")
            if arn.startswith("arn:aws:s3:::"):
                bucket_name = arn.split(":::")[-1]
                break

    return bucket_name


def remediate_public_bucket(bucket_name):
    """Enable all S3 Block Public Access settings."""

    if bucket_name not in ALLOWED_BUCKETS:
        raise ValueError(
            "Bucket is not in the approved remediation list."
        )

    logger.info("Applying public access protection to %s", bucket_name)

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    logger.info("Public access protection enabled for %s", bucket_name)


def lambda_handler(event, context):
    """AWS Lambda entry point."""

    try:
        detail = event.get("detail", {})
        event_name = detail.get("eventName")
        event_source = detail.get("eventSource")

        if event_source != "s3.amazonaws.com":
            return {
                "statusCode": 200,
                "body": json.dumps({
                    "message": "Ignored: not an S3 API event."
                })
            }

        if event_name not in SUSPICIOUS_EVENTS:
            return {
                "statusCode": 200,
                "body": json.dumps({
                    "message": "Ignored: event is not monitored."
                })
            }

        bucket_name = get_bucket_name(event)

        if not bucket_name:
            raise ValueError("Could not identify the S3 bucket.")

        remediate_public_bucket(bucket_name)

        return {
            "statusCode": 200,
            "body": json.dumps({
                "message": "S3 public access protection applied.",
                "bucket": bucket_name
            })
        }

    except (ClientError, BotoCoreError, ValueError) as error:
        logger.exception("S3 remediation failed")

        return {
            "statusCode": 500,
            "body": json.dumps({
                "message": "S3 remediation failed.",
                "error": str(error)
            })
        }