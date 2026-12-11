# Cloud Security Incident Response and Automated Alerting

## Project Overview

This project implements a cloud security incident response and automated alerting solution using Amazon Web Services (AWS).

It focuses on detecting suspicious cloud activities, identifying insecure resource configurations, sending security notifications, and supporting automated remediation.

The project follows the NIST incident response lifecycle.

## Objectives

- Detect suspicious AWS API activity.
- Monitor Amazon S3 security configuration changes.
- Identify overly permissive EC2 security-group ingress rules.
- Send automated security notifications.
- Automate selected security remediation procedures.
- Provide manual incident response guidelines.
- Document cloud security operations.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Automation and remediation |
| AWS Lambda | Serverless execution |
| Amazon S3 | Cloud storage security |
| Amazon EC2 | Security-group monitoring |
| Amazon SNS | Security notifications |
| Amazon EventBridge | Event monitoring |
| AWS CloudFormation | Infrastructure deployment |
| AWS CloudTrail | API activity records |
| VS Code | Development environment |
| GitHub | Project version control and hosting |

## Project Structure

```text
Cloud-Security-Incident-Response/
│
├── src/
│   ├── s3_remediation.py
│   ├── security_group_remediation.py
│   ├── alert_handler.py
│   └── __init__.py
│
├── cloudformation/
│   └── security_monitoring.yaml
│
├── documentation/
│   └── INCIDENT_RESPONSE_RUNBOOK.md
│
├── tests/
│   └── test_remediation.py
│
├── scripts/
│   └── validate_project.py
│
├── screenshots/
│
├── README.md
└── requirements.txt
```

## Main Features

### 1. Security Monitoring

Monitors selected AWS API activities related to S3 bucket configurations and EC2 security-group ingress rules.

### 2. Automated Alerting

Uses AWS Lambda and Amazon SNS to send notifications about suspicious cloud activity.

### 3. S3 Security Remediation

Enables S3 Block Public Access settings for explicitly approved buckets.

### 4. Security Group Remediation

Identifies and removes public IPv4 and IPv6 ingress rules from explicitly approved security groups.

### 5. Infrastructure as Code

Uses AWS CloudFormation to define the initial cloud monitoring infrastructure.

### 6. Incident Response Documentation

Provides procedures for detection, analysis, containment, eradication, recovery, and manual intervention.

## Incident Response Lifecycle

1. Detection
2. Analysis
3. Containment
4. Eradication
5. Recovery

## Installation

Clone the repository or download the project files from GitHub.

Install the required Python packages:

```bash
python -m pip install -r requirements.txt
```

## Testing

Run the project validation script:

```bash
python scripts/validate_project.py
```

Run the automated tests:

```bash
python -m pytest tests/
```

## AWS Deployment

The CloudFormation template is located at:

`cloudformation/security_monitoring.yaml`

Review the template, AWS permissions, deployment configuration, and estimated charges before deploying.

Only use approved test resources.

## Security Considerations

- Apply least-privilege IAM permissions.
- Never commit AWS access keys or passwords.
- Restrict automated remediation using resource allowlists.
- Keep test resources private by default.
- Verify all remediation actions.
- Review AWS logs and notifications.
- Clean up unused AWS resources after testing.

## Project Purpose

This project demonstrates practical knowledge of cloud security monitoring, incident response, serverless automation, infrastructure as code, and operational documentation.

## Author

Student Project – Cloud Computing
