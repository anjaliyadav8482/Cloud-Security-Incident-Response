# Cloud Security Incident Response Architecture

## System Architecture

```mermaid
flowchart TD
    A[Cloud Activity / Simulated Event] --> B[Event Detection]
    B --> C[Incident Analysis]
    C --> D{Suspicious Activity?}
    D -->|No| E[Log and Monitor]
    D -->|Yes| F[Alert Handler]
    F --> G[Simulated SNS Notification]
    C --> H[S3 Remediation]
    C --> I[Security Group Remediation]
    H --> J[Verify S3 Public Access Protection]
    I --> K[Verify Public Ingress Removal]
    G --> L[Incident Response Runbook]
    J --> L
    K --> L
    L --> M[Recovery and Documentation]
```

## Main Components

1. Event Detection: Identifies suspicious cloud activity.
2. Alert Handler: Simulates sending security notifications through SNS.
3. S3 Remediation: Enables S3 public-access protection.
4. Security Group Remediation: Removes public ingress rules.
5. Automated Tests: Verifies the remediation functions.
6. Incident Response Runbook: Documents detection, analysis, containment, eradication and recovery.

## Execution Environment

The project is tested locally using Python, Pytest, Moto and mocked AWS services.

The CloudFormation template is included for future AWS deployment. No live AWS deployment has been performed.
```