# Capstone 8: Secure, Automated, Multi-Account Cloud Platform

Regulated fintech scenario (Central Bank of Kenya). Region us-east-1. Everything is scripted and reproducible from the management account (CloudShell) plus one GitHub Actions workflow.

![architecture](docs/architecture.png)

Full write-up: [docs/REPORT.md](docs/REPORT.md) (architecture, rationale, threat model, four attack scenarios, exam answers).

## Layout

| Path | Purpose |
|---|---|
| `scripts/lib.sh` | shared helpers (account lookup, assume-role, package and deploy) |
| `scripts/01_org.sh` | OUs, member accounts, org CloudTrail to the log-archive account, SCP attachment |
| `scripts/02_scp_demo.sh` | SCP overrides local admin: terminate and StopLogging denied |
| `scripts/02b_boundary_demo.sh` | DevOpsEngineer role blocked by the permission boundary |
| `scripts/03a_certificate.sh`, `03b_platform.sh`, `03c_update_iam.sh` | ACM cert, platform stack, IAM and OIDC update |
| `scripts/04_scenario1_s3.sh`, `04b_scenario1_recheck.sh` | S3 misconfiguration and Config remediation |
| `scripts/05_scenario2_guardduty.sh`, `restore_instance.sh` | GuardDuty sample finding through Step Functions, then un-isolate |
| `scripts/07_scenario4_waf.sh`, `07b_rate_limit.sh` | SQLi, XSS and rate-limit attacks |
| `scripts/08_encryption_evidence.sh` | KMS, S3, secrets, logs, ALB listener and ACM evidence |
| `scripts/teardown.sh` | remove billable resources |
| `templates/` | CloudFormation: logging-account, prod-iam, prod-security, prod-app |
| `lambdas/`, `statemachine/` | incident response code and Amazon States Language |
| `policies/` | SCP and permission boundary JSON |
| `.github/workflows/deploy.yml` | OIDC deploy, no stored keys |
| `docs/screenshots/` | console and CLI evidence (26 images) |
| `evidence/` | workflow logs for the OIDC success and the blocked-branch run |

## Deliverable index

| Requirement | Evidence |
|---|---|
| Org diagram, SCP JSON | `docs/architecture.png`, `policies/scp-production.json` |
| SCP denied action | screenshots 02, 03 |
| Centralized CloudTrail logs | screenshot 01 |
| Boundary JSON and blocked action | `policies/permission-boundary.json`, screenshot 04 |
| OIDC trust JSON and workflow log | screenshot 05, 06, `evidence/06_oidc_workflow_log.txt` |
| Step Functions JSON, Lambda code, executions | `statemachine/`, `lambdas/`, screenshots 09, 15 |
| Config dashboard, remediation, Security Hub | screenshots 07, 08, 12, 13, 14 |
| WAF rules, blocked requests, curl tests | screenshots 10, 11, 16, 17 |
| KMS, S3 aws:kms, ALB HTTPS, certificate | screenshots 18 to 23 |
| SNS proof (incident email, Security Hub HIGH and CRITICAL alerts) | screenshots 25, 26 |
| Scenario 3 (unauthorized branch) | screenshot 24, `evidence/09_scenario3_oidc_unauthorized_branch.txt` |

## Reproduce

1. Management account, as IAM user `cap8-admin`: `bash scripts/01_org.sh`, then `02_scp_demo.sh`, `03a_certificate.sh` (add the printed ACM validation CNAME at your DNS), `03b_platform.sh`, `03c_update_iam.sh`.
2. Confirm the SNS email subscription.
3. Run `02b`, `04`, `05`, `07`, `07b`, `08` and the GitHub workflow.
4. Clean up: `bash scripts/teardown.sh`, then remove the DNS records.
