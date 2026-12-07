# Capstone 8 Report: Secure, Automated, Multi-Account Cloud Platform

Author: GIOVESS. Scenario: a Central Bank of Kenya regulated fintech. Region: us-east-1. Accounts: management 394624472911, cap8-logarchive, cap8-prod 917416280931, cap8-dev.

![architecture](architecture.png)

## 1. Architecture

**Multi-account foundation.** AWS Organizations with all features enabled. Root has three OUs: Security (holds cap8-logarchive), Production (cap8-prod) and Development (cap8-dev). An organization CloudTrail in the management account delivers every account's events to a bucket in the log-archive account, so workload admins cannot edit their own audit trail. The SCP in `policies/scp-production.json` is attached to the Production OU and denies `ec2:TerminateInstances` and `cloudtrail:StopLogging`.

**Identity flow.** Humans use the IAM user `cap8-admin` (no console power beyond AssumeRole) to enter member accounts through `OrganizationAccountAccessRole`, and the `DevOpsEngineer` role carries the permission boundary in `policies/permission-boundary.json`. Pipelines never hold keys: GitHub Actions requests an OIDC token and calls `sts:AssumeRoleWithWebIdentity` on `cap8-github-deploy`, whose trust policy pins the audience and the `sub` claim to this repository and the `main` branch.

**Incident response pipeline.** GuardDuty finding, EventBridge rule (severity 7 or higher), Step Functions state machine, then three Lambdas: validate, log evidence to an SSE-KMS S3 bucket, isolate the EC2 instance (quarantine security group plus tags). SNS emails the result. Failures route to a `NotifyFailure` state.

**Compliance.** AWS Config with `s3-bucket-server-side-encryption-enabled` and `s3-default-encryption-kms`, both wired to SSM Automation remediation. Security Hub with the AWS Foundational Security Best Practices standard aggregates GuardDuty, Config and Inspector. An EventBridge rule forwards HIGH and CRITICAL findings to SNS.

**Application edge.** Internet, WAFv2 web ACL, ALB, EC2. The ACL runs `AWSManagedRulesCommonRuleSet`, `AWSManagedRulesSQLiRuleSet` and a rate rule of 100 requests per 5 minutes per IP. WAF logs go to CloudWatch Logs encrypted with the CMK.

**Encryption.** One customer managed key, alias `cap8-platform`, automatic rotation every 365 days. It protects S3 evidence and demo buckets, Secrets Manager, EBS, CloudWatch log groups and the Lambda environment. ACM issues an EC-prime256v1 certificate for `cap8.giovannibwayo.site`. The ALB serves HTTPS 443 with `ELBSecurityPolicy-TLS13-1-2-2021-06` and redirects HTTP 80 to 443 with a 301.

## 2. Service rationale

| Need | Service | Why this and not the alternative |
|---|---|---|
| Blast-radius isolation, guardrails | Organizations + SCP | Guardrails sit above account admins; per-account IAM cannot be trusted for this |
| Tamper-resistant audit | Org trail to log-archive | Separate account, so a compromised workload account cannot delete evidence |
| Least privilege for engineers | Permission boundary | Caps what delegated role creators can grant |
| Keyless CI | GitHub OIDC | Short-lived credentials, bound to repo and branch |
| Detection | GuardDuty, Inspector, Config | Managed, no agents to run for the control plane signals |
| Response | EventBridge + Step Functions + Lambda | Deterministic, auditable, retryable workflow instead of ad hoc scripts |
| Drift correction | Config + SSM Automation | Fixes the resource, not just the alert |
| Web protection | WAF at the ALB | The app has no CloudFront; the ALB is the single entry point |
| Data protection | KMS CMK + ACM | Key policy control, rotation, audit trail in CloudTrail; managed certificate renewal |

## 3. Threat model

| Threat | Control | Detective control |
|---|---|---|
| Insider or stolen admin deletes instances or stops logging | SCP deny | Org CloudTrail |
| Engineer deletes data or strips their own boundary | Permission boundary with explicit deny | CloudTrail, Config |
| Stolen CI credential | No static keys; OIDC trust on repo and branch | CloudTrail `AssumeRoleWithWebIdentity` failures |
| Forked or rogue branch deploys to prod | `sub` condition | Failed workflow run |
| Public or unencrypted bucket | Config rule plus auto-remediation | Security Hub finding, then cleared |
| Compromised EC2 (crypto mining, C2) | Step Functions isolation | GuardDuty, SNS |
| SQLi, XSS, scraping, L7 flood | WAF managed rules and rate rule | WAF logs |
| Eavesdropping, downgrade | TLS 1.3 policy, HTTP to HTTPS redirect | ALB access logs |
| Key misuse or no rotation | CMK policy, rotation | CloudTrail KMS events |

## 4. How automation reduces risk

Mean time to contain drops from the human triage cycle to seconds: the isolation Lambda ran inside the same Step Functions execution that logged the evidence. Remediation is idempotent and identical on every run, which removes the variance between responders. Everything is infrastructure as code (CloudFormation plus scripts), so the environment can be rebuilt, reviewed in pull requests and diffed against drift. Evidence is written to S3 at the moment of detection, so the record exists before anyone touches the instance.

## 5. Best-practice alignment

DevOps: infrastructure as code, pipeline without secrets, repeatable scripts, tear-down automation, evidence stored with the code. AWS Well-Architected Security pillar: identity foundation (SCP, boundary, OIDC), detection (GuardDuty, Security Hub, Config), infrastructure protection (WAF, TLS), data protection (KMS, ACM), incident response (Step Functions runbook). CBK-style controls map as: segregated logging account (audit integrity), encryption at rest and in transit, least privilege, continuous compliance evidence.

## 6. Attack scenarios

### Scenario 1: S3 misconfiguration
- **Action:** deployed a bucket without KMS default encryption in cap8-prod (`scripts/04_scenario1_s3.sh`).
- **Automation:** Config evaluated `s3-default-encryption-kms` as NON_COMPLIANT; the SSM Automation remediation applied SSE-KMS with the CMK.
- **Logs and system change:** SSM execution succeeded; bucket default encryption changed to `aws:kms`; Config returned COMPLIANT (screenshots 07, 08, 12, 13).
- **Alert:** Security Hub raised the finding and cleared it after remediation (screenshot 14).
- **Finding worth recording:** since 2023 every new S3 bucket is SSE-S3 encrypted by default, so the required rule `s3-bucket-server-side-encryption-enabled` is compliant on arrival and cannot demonstrate remediation. The KMS-default rule is the one that can fail, so it carries the demonstration.

### Scenario 2: compromised EC2 via GuardDuty
- **Action:** GuardDuty sample finding generated.
- **Automation:** EventBridge matched severity 7 or higher and started the state machine. Validate, log to S3, isolate, notify (screenshots 09, 15).
- **System change:** the instance moved to the quarantine security group and was tagged; the finding JSON was stored in the evidence bucket under `findings/YYYY/MM/DD/` as SSE-KMS (screenshot 22).
- **Alert:** SNS publish recorded in the execution history. `restore_instance.sh` reverses the isolation for repeat runs.

### Scenario 3: deploy from an unauthorized source
- **Action:** same workflow dispatched from branch `rogue-feature`.
- **Automation:** IAM evaluated the OIDC token against the trust policy; the `sub` was `...:ref:refs/heads/rogue-feature`, which does not match `main`.
- **Log:** `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`; the deploy steps were skipped (screenshot 24, `evidence/09_scenario3_oidc_unauthorized_branch.txt`).
- **System change:** none. No resources were created. The legitimate `main` run succeeded earlier (screenshot 06).
- **Finding worth recording:** GitHub now emits immutable IDs in the `sub` claim for this repository (`repo:GIOVESS@134738410/aws-capstone-eight@1487631668:ref:refs/heads/main`). The first run failed on the legacy format. The trust policy now accepts both forms, still pinned to the repo and branch.

### Scenario 4: web attacks
- **Action:** curl SQLi (`' OR 1=1--`), XSS (`<script>`) and 600 parallel requests (`scripts/07_scenario4_waf.sh`, `07b_rate_limit.sh`).
- **Automation:** SQLiRuleSet and CommonRuleSet returned 403; the rate rule blocked the flood.
- **Logs:** WAF CloudWatch logs show BLOCK actions with terminating rule names (screenshots 10, 11, 16, 17).
- **Finding worth recording:** the rate rule evaluates over a sliding window with latency, so a slow sequential loop did not trip it. A parallel burst did, and the block persisted while the rate stayed above the limit.

## 7. Exam-style answers

**1. SCP versus permission boundary.** An SCP is an organization-level filter on an account or OU. It grants nothing, applies to every principal in the member account including its root user, and cannot be changed by account admins. A permission boundary is an IAM-level ceiling attached to one user or role; the effective permission is the intersection of the identity policy and the boundary. Use SCPs for account-wide guardrails the business owns (no StopLogging); use boundaries to let teams create roles safely without exceeding a limit (no S3 deletes). Neither affects the management account's SCP scope, and both must allow an action for it to work.

**2. Why OIDC beats long-lived credentials.** OIDC exchanges a short-lived signed token for credentials that last minutes, so there is nothing to store, rotate or leak in repository secrets. The trust policy binds access to claims (audience, repository, branch), giving per-pipeline identity and a precise CloudTrail trail. Access revokes by editing the trust policy. A leaked access key works from anywhere until someone notices; a leaked OIDC token expires fast and is useless outside the claim conditions.

**3. How Step Functions gives consistent remediation.** The runbook is encoded as a state machine: the same ordered steps run for every finding, with explicit retries and backoff, catch paths that notify on failure, and a Choice state for the severity gate. Execution history records each state's input and output, which serves as an audit trail. Compared with a single Lambda or a human checklist, steps are individually testable, resumable and visible, and a change to the process is a reviewed change to the definition.

**4. WAF at the ALB versus CloudFront.** Attach WAF to the ALB when the application is regional, the ALB is the only public entry, and you need inspection close to the workload with VPC-level targets; it also keeps traffic and logs in one region for data residency. Attach to CloudFront when you need global edge filtering, absorbing volumetric load before it reaches the region, caching, and a single policy across many origins. Best practice for global apps is both. For this single-region fintech app without a CDN, the ALB placement is the correct, cheaper choice.

**5. Why auto-remediation is critical for compliance.** Compliance is a continuous state, not an audit-day snapshot. Manual remediation leaves a window in which a regulated resource is non-compliant, and that window grows with alert volume and staffing. Auto-remediation closes the window in minutes, produces timestamped evidence (Config history, SSM execution) for the regulator, and applies one standard fix. Guardrails on the remediation role and an allow-list of rules keep it safe.
