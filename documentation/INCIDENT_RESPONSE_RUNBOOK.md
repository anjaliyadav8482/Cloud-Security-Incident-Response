# CLOUD SECURITY INCIDENT RESPONSE RUNBOOK

## 1. Introduction

This runbook provides a structured procedure for identifying, analysing, containing, removing, and recovering from security incidents in an AWS cloud environment.

The project focuses on detecting suspicious AWS API activity, protecting Amazon S3 buckets, identifying insecure EC2 security-group rules, and sending automated alerts using AWS Lambda, Amazon SNS, and Amazon EventBridge.

## 2. Project Objectives

- Detect suspicious cloud activities.
- Identify possible S3 bucket exposure.
- Detect overly permissive security-group ingress rules.
- Generate automated security alerts.
- Automate selected remediation activities.
- Provide manual procedures when automation fails.
- Follow the NIST incident response lifecycle.

## 3. Scope

The runbook covers:

- Amazon S3 security.
- Amazon EC2 security groups.
- AWS Lambda automation.
- Amazon SNS notifications.
- Amazon EventBridge monitoring.
- AWS CloudFormation infrastructure.

All testing must be performed in an approved test environment.

## 4. Incident Scenario

### Scenario: Suspicious S3 Bucket Configuration Change

An administrator or unauthorised user changes an S3 bucket access-control configuration.

Such a change may expose sensitive information if public access protections are weakened.

The monitoring system detects selected S3 API events through Amazon EventBridge and sends a notification using AWS Lambda and SNS.

## 5. Incident Response Lifecycle

### 5.1 Detection

Objective: Identify suspicious cloud activity.

Activities:

1. Monitor AWS API activity through CloudTrail events.
2. Receive matching events through EventBridge.
3. Identify suspicious S3 and EC2 API operations.
4. Invoke the alert Lambda function.
5. Send a security notification through SNS.
6. Record the event details and timestamp.

Examples of monitored events:

- PutBucketAcl
- PutBucketPolicy
- PutBucketPublicAccessBlock
- AuthorizeSecurityGroupIngress

### 5.2 Analysis

Objective: Understand the nature and impact of the incident.

Activities:

1. Review the security alert.
2. Identify the affected AWS resource.
3. Check the event name, account, region, and timestamp.
4. Review relevant CloudTrail records.
5. Determine whether the activity was authorised.
6. Assess the potential impact.
7. Record investigation findings.

### 5.3 Containment

Objective: Prevent further security exposure.

S3 containment:

1. Identify the affected bucket.
2. Verify that it is an approved test resource.
3. Enable all S3 Block Public Access settings.
4. Verify the bucket's public access configuration.

EC2 containment:

1. Identify the affected security group.
2. Inspect its inbound rules.
3. Identify public IPv4 or IPv6 ingress ranges.
4. Verify that the group is approved for remediation.
5. Remove only the identified public ingress rules.

### 5.4 Eradication

Objective: Remove the cause of the incident.

Activities:

1. Identify the configuration change responsible for the incident.
2. Remove unauthorised access permissions.
3. Review bucket policies and access-control settings.
4. Review security-group ingress rules.
5. Investigate potentially compromised credentials.
6. Rotate credentials if compromise is confirmed.
7. Document all corrective actions.

### 5.5 Recovery

Objective: Restore secure and normal operations.

Activities:

1. Verify that the affected resource is secure.
2. Confirm that legitimate access still works.
3. Review the latest monitoring events.
4. Confirm that alert notifications are working.
5. Restore approved services when safe.
6. Monitor the environment for repeated suspicious activity.
7. Close the incident after verification.

## 6. Automated Response Components

### 6.1 S3 Remediation Lambda

File: src/s3_remediation.py

Purpose:

- Detect selected suspicious S3 API events.
- Identify the affected bucket.
- Check whether the bucket is approved for remediation.
- Enable all four S3 Block Public Access settings.
- Record the remediation result.

### 6.2 Security Group Remediation Lambda

File: src/security_group_remediation.py

Purpose:

- Detect security-group ingress changes.
- Identify the affected security group.
- Check the approved security-group list.
- Identify public IPv4 and IPv6 ingress rules.
- Remove only the identified public ingress rules.

### 6.3 Alert Notification Lambda

File: src/alert_handler.py

Purpose:

- Receive suspicious event information.
- Prepare a structured security alert.
- Publish the alert to an SNS topic.
- Record notification results.

## 7. Manual Intervention Guidelines

Automation may fail because of permission problems, unavailable services, incorrect configurations, or missing event information.

When automation fails:

1. Notify the responsible cloud administrator.
2. Review the Lambda execution logs in Amazon CloudWatch.
3. Check the affected resource manually.
4. Verify the IAM permissions.
5. Correct the resource configuration using the AWS Console.
6. Verify the security configuration.
7. Record the actions performed.
8. Escalate unresolved incidents to the security team.

Never disable security protections simply to make an application work.

## 8. Incident Escalation

| Severity | Example | Action |
|---|---|---|
| Critical | Confirmed sensitive-data exposure | Immediate security-team escalation |
| High | Unauthorised access configuration | Urgent investigation and containment |
| Medium | Suspicious but unconfirmed activity | Investigate and monitor |
| Low | Expected administrative activity | Record and close after verification |

## 9. Evidence Collection

Collect the following information:

- Incident identification number.
- Event name and event source.
- AWS account and region.
- Affected resource identifier.
- Event timestamp.
- CloudTrail event details.
- Lambda execution logs.
- SNS notification details.
- Remediation actions.
- Final verification results.

Do not include passwords, access keys, or other secrets in incident reports.

## 10. Security Best Practices

- Apply least-privilege IAM permissions.
- Enable S3 Block Public Access.
- Monitor AWS API activity.
- Use approved resource allowlists for automated remediation.
- Protect AWS credentials.
- Enable encryption for stored data.
- Review CloudWatch logs regularly.
- Test automation in a controlled environment.
- Maintain backups and recovery procedures.

## 11. Testing and Validation

The project should be tested using simulated security events and approved test resources.

Validation activities:

1. Verify that the CloudFormation template is valid.
2. Verify that EventBridge detects the selected events.
3. Verify that the alert Lambda receives an event.
4. Verify that SNS sends a notification.
5. Test S3 remediation using an approved test bucket.
6. Test security-group remediation using an approved test group.
7. Verify that unapproved resources are not modified.
8. Record test results and screenshots.

Do not deliberately expose a real bucket or production security group to the public internet.

## 12. Conclusion

This incident response runbook provides a structured approach to managing AWS cloud security incidents.

By combining monitoring, automated alerting, controlled remediation, and manual intervention procedures, the project improves cloud security visibility and supports a consistent incident response process.