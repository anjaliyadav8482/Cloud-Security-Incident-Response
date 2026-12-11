import json
import logging
import os

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

sns = boto3.client(
    "sns",
    region_name=os.environ.get("AWS_REGION", "ap-south-1")
)

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")


def lambda_handler(event, context):
    """Send an SNS notification about a suspicious cloud event."""

    try:
        if not SNS_TOPIC_ARN:
            raise ValueError(
                "SNS_TOPIC_ARN environment variable is not configured."
            )

        detail = event.get("detail", {})

        alert = {
            "alert_type": "Cloud Security Incident",
            "event_source": detail.get("eventSource", "Unknown"),
            "event_name": detail.get("eventName", "Unknown"),
            "event_time": event.get("time", "Unknown"),
            "region": event.get("region", "Unknown"),
            "account": event.get("account", "Unknown"),
            "resources": detail.get("resources", [])
        }

        message = json.dumps(alert, indent=4, default=str)

        response = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="Cloud Security Incident Alert",
            Message=message
        )

        logger.info(
            "Security alert sent. Message ID: %s",
            response.get("MessageId")
        )

        return {
            "statusCode": 200,
            "body": json.dumps({
                "message": "Security alert sent successfully.",
                "message_id": response.get("MessageId")
            })
        }

    except (ClientError, BotoCoreError, ValueError) as error:
        logger.exception("Failed to send security alert")

        return {
            "statusCode": 500,
            "body": json.dumps({
                "message": "Failed to send security alert.",
                "error": str(error)
            })
        }