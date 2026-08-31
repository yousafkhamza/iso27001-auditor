# iso27001-auditor

Single-machine, read-only AWS scanner that checks EC2, RDS, EKS, ECS,
ECR, ElastiCache, DynamoDB, Lambda, SQS/SNS, EFS, Secrets Manager, ACM,
IAM, S3, CloudTrail, GuardDuty, Config, and KMS against ISO 27001:2022
Annex A controls, and produces an HTML + JSON evidence report — each
finding with the exact resource ID and copy-pasteable remediation steps.

Run it from one machine holding a read-only IAM role. No agents, no
infrastructure to stand up, no write access to your account required for
the scan itself.

**→ See [`ACCESS.md`](./ACCESS.md) for exactly which IAM permissions this
tool needs and why — read this before attaching a policy.**

**→ [View the project site](https://yousafkhamza.github.io/iso27001-auditor/)**

## Quickstart

```bash
pip install -r requirements.txt --break-system-packages
export AWS_PROFILE=audit-readonly   # or rely on an instance role / env creds
python3 iso27001_auditor.py --regions us-east-1,eu-central-1 --out ./report
```

Open `./report/iso27001-report.html`. Exit code is `1` if any control has
a FAIL finding — wire this into CI for continuous compliance checking, or
run it as a cron job and archive dated reports for audit evidence.

## Controls covered

| ID | Control | What's checked |
|----|---------|-----------------|
| A.5.15/A.5.17 | Access control & authentication | Root/IAM MFA, password policy, stale access keys |
| A.8.24 | Cryptography | EBS/RDS/S3 encryption-at-rest, KMS key rotation |
| A.8.16 | Monitoring | CloudTrail multi-region, GuardDuty, VPC Flow Logs |
| A.8.9 | Configuration management | AWS Config recorder status |
| A.8.12 | Data leakage prevention | S3 Public Access Block, 0.0.0.0/0 security group ingress |
| A.8.13 | Information backup | RDS backup retention, AWS Backup plan coverage |
| A.8.20 | Network & endpoint hardening | IMDSv2 enforcement, public IP exposure on EC2 |
| EKS | Cluster hardening | Control plane logging, public endpoint CIDR, secrets KMS encryption |
| ECS | Task hardening | Privileged containers, plaintext-looking secret env vars |
| ECR | Registry hardening | Scan-on-push, repo encryption type (AES256 vs KMS), tag immutability |
| ElastiCache | Cache hardening | Encryption at rest/in transit, AUTH token (Redis replication groups) |
| RDS | DB hardening | Publicly accessible flag, deletion protection, IAM DB auth |
| DynamoDB | Table hardening | Encryption type (default vs KMS), point-in-time recovery |
| Lambda | Function hardening | Env var KMS encryption, public Function URL exposure |
| SQS/SNS | Messaging encryption | SSE on queues, KMS key on topics |
| EFS | File system encryption | Encrypted-at-rest flag |
| SecretsManager | Secret rotation | Automatic rotation enabled per secret |
| ACM | Certificate expiry | Flags certs expired or expiring within 30 days |

**All service checks skip cleanly if you're not using that service** — an
empty DynamoDB/Lambda/SQS/EFS/etc. account shows an INFO line, never a
false failure or a crash.

## Remediation, built in

Every control section in the HTML report includes a **"How to fix"** box
whenever it has a WARN/FAIL finding — concrete AWS CLI commands, not just
a red status. The same text is in the JSON export under each control's
`remediation` field, so findings can auto-file as tickets.

## Optional: push report to S3

Off by default. Uses the `aws` CLI directly (`aws s3 cp` + `aws s3
presign`), one region for both commands, so they can never disagree:

```bash
python3 iso27001_auditor.py --regions eu-central-1 --out ./report \
  --s3-bucket my-audit-bucket --s3-region eu-central-1
```

The bucket keeps Block Public Access **on** — sharing is via an expiring
presigned URL, never a public bucket policy. See `ACCESS.md` for the
scoped write policy this requires (separate from the read-only audit
role, and limited to one bucket/prefix).

## Extending it

Each check is a self-contained `Auditor.check_*` method that calls
`self.add(control_id, control_name, description, status, resource, detail, region)`.
To add a control, write a new method and register it in `run_all()` — no
changes needed to the report renderer.

## Design notes

- Every AWS call is wrapped so a missing permission or unsupported region
  just gets skipped and logged — the tool never crashes on a partial
  policy.
- Nothing is written back to AWS by the audit itself; it's read-only
  end to end. The only write path is the optional, separately-scoped S3
  push.
- The ECS "plaintext secret" check is a heuristic (env var names
  containing SECRET/PASSWORD/TOKEN/KEY) — verify manually, it's a WARN
  not a FAIL.

## License

MIT — see [`LICENSE`](./LICENSE).
