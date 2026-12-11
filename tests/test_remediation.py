import sys
import json
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
from moto import mock_aws

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.security_group_remediation import find_public_permissions
from src import security_group_remediation as sg_module
from src import s3_remediation as s3_module
from src import alert_handler


# 1. Security group detection tests

def test_detects_public_ipv4_rule():
    permissions = [{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }]

    result = find_public_permissions(permissions)

    assert len(result) == 1
    assert result[0]["IpRanges"] == [{"CidrIp": "0.0.0.0/0"}]


def test_detects_public_ipv6_rule():
    permissions = [{
        "IpProtocol": "tcp",
        "FromPort": 443,
        "ToPort": 443,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}]
    }]

    result = find_public_permissions(permissions)

    assert len(result) == 1


def test_ignores_private_ip_rule():
    permissions = [{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "192.168.1.0/24"}]
    }]

    assert find_public_permissions(permissions) == []


def test_ignores_empty_permissions():
    assert find_public_permissions([]) == []


def test_detects_only_public_ranges():
    permissions = [{
        "IpProtocol": "tcp",
        "FromPort": 80,
        "ToPort": 80,
        "IpRanges": [
            {"CidrIp": "10.0.0.0/8"},
            {"CidrIp": "0.0.0.0/0"}
        ]
    }]

    result = find_public_permissions(permissions)

    assert result[0]["IpRanges"] == [
        {"CidrIp": "0.0.0.0/0"}
    ]


# 2. Security group remediation test

def test_security_group_removes_public_rule(monkeypatch):
    mock_ec2 = Mock()

    mock_ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }]
        }]
    }

    monkeypatch.setattr(sg_module, "ec2", mock_ec2)
    monkeypatch.setattr(
        sg_module, "ALLOWED_SECURITY_GROUPS", {"sg-test123"}
    )

    result = sg_module.remediate_security_group("sg-test123")

    assert result == "Public ingress rules removed successfully."
    mock_ec2.revoke_security_group_ingress.assert_called_once()


# 3. S3 remediation tests

def test_s3_public_access_protection(monkeypatch):
    with mock_aws():
        test_s3 = boto3.client(
            "s3",
            region_name="ap-south-1"
        )

        bucket = "cloud-security-test-bucket-12345"

        test_s3.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={
                "LocationConstraint": "ap-south-1"
            }
        )

        monkeypatch.setattr(s3_module, "s3", test_s3)
        monkeypatch.setattr(
            s3_module, "ALLOWED_BUCKETS", {bucket}
        )

        s3_module.remediate_public_bucket(bucket)

        settings = test_s3.get_public_access_block(
            Bucket=bucket
        )["PublicAccessBlockConfiguration"]

        assert settings["BlockPublicAcls"] is True
        assert settings["IgnorePublicAcls"] is True
        assert settings["BlockPublicPolicy"] is True
        assert settings["RestrictPublicBuckets"] is True


def test_s3_rejects_unapproved_bucket(monkeypatch):
    monkeypatch.setattr(
        s3_module, "ALLOWED_BUCKETS", set()
    )

    with pytest.raises(ValueError):
        s3_module.remediate_public_bucket(
            "unapproved-test-bucket"
        )


# 4. SNS alert test

def test_alert_handler_sends_notification(monkeypatch):
    mock_sns = Mock()
    mock_sns.publish.return_value = {
        "MessageId": "test-message-123"
    }

    monkeypatch.setattr(alert_handler, "sns", mock_sns)
    monkeypatch.setattr(
        alert_handler,
        "SNS_TOPIC_ARN",
        "arn:aws:sns:ap-south-1:123456789012:test-topic"
    )

    event = {
        "time": "2026-12-11T10:00:00Z",
        "region": "ap-south-1",
        "account": "123456789012",
        "detail": {
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "resources": []
        }
    }

    result = alert_handler.lambda_handler(event, None)

    assert result["statusCode"] == 200

    body = json.loads(result["body"])
    assert body["message_id"] == "test-message-123"

    mock_sns.publish.assert_called_once()