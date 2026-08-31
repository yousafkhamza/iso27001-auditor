#!/usr/bin/env python3
"""
iso27001-auditor
=================
Single-machine, read-only AWS ISO 27001:2022 (Annex A) evidence scanner.

Run this from one machine that holds a read-only IAM role/user. It walks
EC2, RDS, EKS, ECS, IAM, S3, CloudTrail, GuardDuty, Config, and KMS and
produces a control-by-control evidence report (HTML + JSON) with the
exact resource IDs backing each finding, so you can hand it straight to
an auditor or drop it into your ISMS evidence folder.

Required IAM permissions (read-only, attach as a managed policy):
    - iam:GetAccountPasswordPolicy, iam:GetAccountSummary, iam:ListUsers,
      iam:ListMFADevices, iam:ListAccessKeys, iam:GetAccessKeyLastUsed,
      iam:ListVirtualMFADevices, iam:GenerateCredentialReport,
      iam:GetCredentialReport
    - ec2:DescribeInstances, ec2:DescribeVolumes, ec2:DescribeSecurityGroups,
      ec2:DescribeFlowLogs, ec2:DescribeSnapshots, ec2:GetEbsEncryptionByDefault
    - rds:DescribeDBInstances, rds:DescribeDBSnapshots
    - eks:ListClusters, eks:DescribeCluster
    - ecs:ListClusters, ecs:DescribeClusters, ecs:ListTaskDefinitions,
      ecs:DescribeTaskDefinition
    - s3:ListAllMyBuckets, s3:GetBucketEncryption, s3:GetPublicAccessBlock,
      s3:GetBucketPolicyStatus
    - cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus
    - guardduty:ListDetectors, guardduty:GetDetector
    - config:DescribeConfigurationRecorders, config:DescribeConfigurationRecorderStatus
    - kms:ListKeys, kms:GetKeyRotationStatus
    - backup:ListBackupPlans, backup:ListProtectedResources
    - sts:GetCallerIdentity

Usage:
    pip install boto3 --break-system-packages
    export AWS_PROFILE=audit-readonly   # or use instance role / env creds
    python3 iso27001_auditor.py --regions us-east-1,eu-central-1 --out ./report

Output:
    ./report/iso27001-report.html   <- open this, share with auditor
    ./report/iso27001-report.json   <- machine-readable, for CI gating
"""

import argparse
import json
import os
import sys
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

try:
    import boto3
    from botocore.exceptions import ClientError, BotoCoreError
except ImportError:
    print("boto3 is required: pip install boto3 --break-system-packages", file=sys.stderr)
    sys.exit(1)

STATUS_PASS = "pass"
STATUS_WARN = "warn"
STATUS_FAIL = "fail"
STATUS_INFO = "info"  # informational, e.g. "no resources of this type found"


@dataclass
class Finding:
    control_id: str
    control_name: str
    status: str            # pass / warn / fail / info
    resource: str          # resource id / arn / "account"
    detail: str            # human-readable evidence line
    region: Optional[str] = None


@dataclass
class ControlResult:
    control_id: str
    control_name: str
    description: str
    findings: list = field(default_factory=list)

    @property
    def rollup_status(self):
        statuses = {f.status for f in self.findings}
        if not statuses or statuses == {STATUS_INFO}:
            return STATUS_INFO
        if STATUS_FAIL in statuses:
            return STATUS_FAIL
        if STATUS_WARN in statuses:
            return STATUS_WARN
        return STATUS_PASS


class Auditor:
    def __init__(self, regions):
        self.regions = regions
        self.results = {}  # control_id -> ControlResult
        self.sts = boto3.client("sts")
        self.account_id = None
        self.errors = []

    def add(self, control_id, control_name, description, status, resource, detail, region=None):
        if control_id not in self.results:
            self.results[control_id] = ControlResult(control_id, control_name, description)
        self.results[control_id].findings.append(
            Finding(control_id, control_name, status, resource, detail, region)
        )

    def safe_call(self, fn, *args, **kwargs):
        """Call an AWS API method, swallow access-denied/region errors, record them."""
        try:
            return fn(*args, **kwargs)
        except (ClientError, BotoCoreError) as e:
            self.errors.append(f"{fn.__qualname__ if hasattr(fn, '__qualname__') else fn}: {e}")
            return None

    # ---------------------------------------------------------------
    # Identity
    # ---------------------------------------------------------------
    def check_identity(self):
        ident = self.safe_call(self.sts.get_caller_identity)
        if ident:
            self.account_id = ident["Account"]

    # ---------------------------------------------------------------
    # A.5.15 / A.5.17 - Access control & authentication
    # ---------------------------------------------------------------
    def check_iam(self):
        cid, cname = "A.5.15/A.5.17", "Access control & authentication information"
        desc = "MFA enforcement, password policy strength, and stale credential hygiene."
        iam = boto3.client("iam")

        policy = self.safe_call(iam.get_account_password_policy)
        if policy:
            p = policy["PasswordPolicy"]
            ok = p.get("MinimumPasswordLength", 0) >= 14 and p.get("RequireSymbols") and \
                 p.get("RequireNumbers") and p.get("MaxPasswordAge", 999) <= 90
            self.add(cid, cname, desc,
                     STATUS_PASS if ok else STATUS_WARN,
                     "account-password-policy",
                     f"MinLength={p.get('MinimumPasswordLength')}, "
                     f"MaxAge={p.get('MaxPasswordAge')}, "
                     f"RequireSymbols={p.get('RequireSymbols')}, "
                     f"RequireNumbers={p.get('RequireNumbers')}")
        else:
            self.add(cid, cname, desc, STATUS_FAIL, "account-password-policy",
                     "No account password policy configured (or IAM users unused — verify SSO instead).")

        summary = self.safe_call(iam.get_account_summary)
        if summary:
            root_mfa = summary["SummaryMap"].get("AccountMFAEnabled", 0)
            self.add(cid, cname, desc,
                     STATUS_PASS if root_mfa == 1 else STATUS_FAIL,
                     "root-account",
                     f"Root account MFA enabled={bool(root_mfa)}")

        users = self.safe_call(iam.list_users)
        if users:
            for u in users["Users"]:
                uname = u["UserName"]
                mfa = self.safe_call(iam.list_mfa_devices, UserName=uname)
                has_mfa = bool(mfa and mfa["MFADevices"])
                keys = self.safe_call(iam.list_access_keys, UserName=uname)
                stale_key = False
                if keys:
                    for k in keys["AccessKeyMetadata"]:
                        last_used = self.safe_call(iam.get_access_key_last_used,
                                                     AccessKeyId=k["AccessKeyId"])
                        if last_used and "LastUsedDate" in last_used.get("AccessKeyLastUsed", {}):
                            age_days = (datetime.now(timezone.utc) -
                                        last_used["AccessKeyLastUsed"]["LastUsedDate"]).days
                            if age_days > 90:
                                stale_key = True
                self.add(cid, cname, desc,
                         STATUS_PASS if has_mfa else STATUS_FAIL,
                         f"iam-user/{uname}",
                         f"MFA={'enabled' if has_mfa else 'MISSING'}")
                if stale_key:
                    self.add(cid, cname, desc, STATUS_WARN, f"iam-user/{uname}",
                             "Access key unused >90 days — candidate for rotation/removal.")

    # ---------------------------------------------------------------
    # A.8.24 - Use of cryptography
    # ---------------------------------------------------------------
    def check_crypto(self):
        cid, cname = "A.8.24", "Use of cryptography"
        desc = "Encryption-at-rest defaults for EBS/RDS/S3 and KMS key rotation."

        for region in self.regions:
            ec2 = boto3.client("ec2", region_name=region)
            default_enc = self.safe_call(ec2.get_ebs_encryption_by_default)
            if default_enc is not None:
                on = default_enc.get("EbsEncryptionByDefault", False)
                self.add(cid, cname, desc, STATUS_PASS if on else STATUS_FAIL,
                         f"ebs-default-encryption/{region}",
                         f"EBS encryption-by-default={on}", region=region)

            vols = self.safe_call(ec2.describe_volumes)
            if vols:
                unencrypted = [v for v in vols["Volumes"] if not v.get("Encrypted")]
                if unencrypted:
                    for v in unencrypted:
                        attachments = v.get("Attachments", [])
                        attached_to = ", ".join(a["InstanceId"] for a in attachments) or "unattached"
                        self.add(cid, cname, desc, STATUS_FAIL,
                                 f"ebs-volume/{v['VolumeId']}",
                                 f"Unencrypted ({v.get('VolumeType', 'n/a')}, {v.get('Size', '?')}GiB) "
                                 f"— attached to: {attached_to}", region=region)
                else:
                    self.add(cid, cname, desc, STATUS_PASS, f"ebs-volumes/{region}",
                             "All EBS volumes encrypted.", region=region)

            rds = boto3.client("rds", region_name=region)
            dbs = self.safe_call(rds.describe_db_instances)
            if dbs:
                for db in dbs["DBInstances"]:
                    enc = db.get("StorageEncrypted", False)
                    self.add(cid, cname, desc, STATUS_PASS if enc else STATUS_FAIL,
                             f"rds/{db['DBInstanceIdentifier']}",
                             f"StorageEncrypted={enc}", region=region)

            kms = boto3.client("kms", region_name=region)
            keys = self.safe_call(kms.list_keys)
            if keys:
                for k in keys["Keys"]:
                    rot = self.safe_call(kms.get_key_rotation_status, KeyId=k["KeyId"])
                    if rot is not None:
                        enabled = rot.get("KeyRotationEnabled", False)
                        self.add(cid, cname, desc, STATUS_PASS if enabled else STATUS_WARN,
                                 f"kms/{k['KeyId']}", f"Automatic rotation={enabled}", region=region)

        s3 = boto3.client("s3")
        buckets = self.safe_call(s3.list_buckets)
        if buckets:
            for b in buckets["Buckets"]:
                name = b["Name"]
                enc = self.safe_call(s3.get_bucket_encryption, Bucket=name)
                has_enc = enc is not None
                self.add(cid, cname, desc, STATUS_PASS if has_enc else STATUS_FAIL,
                         f"s3/{name}", f"Default encryption={'enabled' if has_enc else 'MISSING'}")

    # ---------------------------------------------------------------
    # A.8.16 - Monitoring activities
    # ---------------------------------------------------------------
    def check_monitoring(self):
        cid, cname = "A.8.16", "Monitoring activities"
        desc = "CloudTrail, GuardDuty, and VPC Flow Logs coverage."

        ct = boto3.client("cloudtrail", region_name=self.regions[0])
        trails = self.safe_call(ct.describe_trails, includeShadowTrails=True)
        if trails:
            multi_region = [t for t in trails["trailList"] if t.get("IsMultiRegionTrail")]
            self.add(cid, cname, desc, STATUS_PASS if multi_region else STATUS_FAIL,
                     "cloudtrail", f"{len(multi_region)} multi-region trail(s) configured.")
        else:
            self.add(cid, cname, desc, STATUS_FAIL, "cloudtrail", "No CloudTrail trails found.")

        for region in self.regions:
            gd = boto3.client("guardduty", region_name=region)
            detectors = self.safe_call(gd.list_detectors)
            if detectors and detectors["DetectorIds"]:
                for did in detectors["DetectorIds"]:
                    det = self.safe_call(gd.get_detector, DetectorId=did)
                    status = det.get("Status") if det else "UNKNOWN"
                    self.add(cid, cname, desc, STATUS_PASS if status == "ENABLED" else STATUS_WARN,
                             f"guardduty/{did}", f"Status={status}", region=region)
            else:
                self.add(cid, cname, desc, STATUS_FAIL, f"guardduty/{region}",
                         "GuardDuty not enabled in this region.", region=region)

            ec2 = boto3.client("ec2", region_name=region)
            flow_logs = self.safe_call(ec2.describe_flow_logs)
            if flow_logs is not None:
                self.add(cid, cname, desc,
                         STATUS_PASS if flow_logs["FlowLogs"] else STATUS_WARN,
                         f"vpc-flow-logs/{region}",
                         f"{len(flow_logs['FlowLogs'])} flow log(s) configured.", region=region)

    # ---------------------------------------------------------------
    # A.8.9 - Configuration management
    # ---------------------------------------------------------------
    def check_config_recorder(self):
        cid, cname = "A.8.9", "Configuration management"
        desc = "AWS Config recorder coverage for drift/configuration change tracking."
        for region in self.regions:
            cfg = boto3.client("config", region_name=region)
            recorders = self.safe_call(cfg.describe_configuration_recorders)
            if recorders and recorders["ConfigurationRecorders"]:
                statuses = self.safe_call(cfg.describe_configuration_recorder_status)
                recording = any(s.get("recording") for s in (statuses or {}).get("ConfigurationRecordersStatus", []))
                self.add(cid, cname, desc, STATUS_PASS if recording else STATUS_WARN,
                         f"config-recorder/{region}", f"Recording={recording}", region=region)
            else:
                self.add(cid, cname, desc, STATUS_FAIL, f"config-recorder/{region}",
                         "No AWS Config recorder in this region.", region=region)

    # ---------------------------------------------------------------
    # A.8.12 - Data leakage prevention
    # ---------------------------------------------------------------
    def check_data_leakage(self):
        cid, cname = "A.8.12", "Data leakage prevention"
        desc = "S3 public access and overly-permissive security group ingress."

        s3 = boto3.client("s3")
        buckets = self.safe_call(s3.list_buckets)
        if buckets:
            for b in buckets["Buckets"]:
                name = b["Name"]
                pab = self.safe_call(s3.get_public_access_block, Bucket=name)
                if pab:
                    cfg = pab["PublicAccessBlockConfiguration"]
                    all_blocked = all(cfg.get(k) for k in
                                       ("BlockPublicAcls", "IgnorePublicAcls",
                                        "BlockPublicPolicy", "RestrictPublicBuckets"))
                    self.add(cid, cname, desc, STATUS_PASS if all_blocked else STATUS_WARN,
                             f"s3/{name}", f"PublicAccessBlock fully enabled={all_blocked}")
                else:
                    self.add(cid, cname, desc, STATUS_FAIL, f"s3/{name}",
                             "No Public Access Block configuration — bucket may be publicly exposable.")

        risky_ports = {22, 3389, 3306, 5432, 6379, 27017, 1433}
        for region in self.regions:
            ec2 = boto3.client("ec2", region_name=region)
            sgs = self.safe_call(ec2.describe_security_groups)
            if sgs:
                for sg in sgs["SecurityGroups"]:
                    for perm in sg.get("IpPermissions", []):
                        for iprange in perm.get("IpRanges", []):
                            if iprange.get("CidrIp") == "0.0.0.0/0":
                                from_p = perm.get("FromPort")
                                if from_p in risky_ports or perm.get("IpProtocol") == "-1":
                                    self.add(cid, cname, desc, STATUS_FAIL,
                                             f"sg/{sg['GroupId']}",
                                             f"0.0.0.0/0 ingress on port {from_p} "
                                             f"({sg.get('GroupName')})", region=region)

    # ---------------------------------------------------------------
    # A.8.13 - Backup
    # ---------------------------------------------------------------
    def check_backup(self):
        cid, cname = "A.8.13", "Information backup"
        desc = "RDS automated backups and AWS Backup plan coverage."
        for region in self.regions:
            rds = boto3.client("rds", region_name=region)
            dbs = self.safe_call(rds.describe_db_instances)
            if dbs:
                for db in dbs["DBInstances"]:
                    retention = db.get("BackupRetentionPeriod", 0)
                    self.add(cid, cname, desc, STATUS_PASS if retention > 0 else STATUS_FAIL,
                             f"rds/{db['DBInstanceIdentifier']}",
                             f"BackupRetentionPeriod={retention} days", region=region)

            backup = boto3.client("backup", region_name=region)
            plans = self.safe_call(backup.list_backup_plans)
            if plans is not None:
                self.add(cid, cname, desc, STATUS_PASS if plans["BackupPlansList"] else STATUS_WARN,
                         f"aws-backup-plans/{region}",
                         f"{len(plans['BackupPlansList'])} backup plan(s) found.", region=region)

    # ---------------------------------------------------------------
    # EKS specific controls (A.8.9 config mgmt + A.8.24 crypto + A.8.16 monitoring)
    # ---------------------------------------------------------------
    def check_eks(self):
        cid, cname = "EKS", "Kubernetes (EKS) cluster hardening"
        desc = "Control plane logging, public endpoint exposure, and secrets encryption."
        found_any = False
        for region in self.regions:
            eks = boto3.client("eks", region_name=region)
            clusters = self.safe_call(eks.list_clusters)
            if not clusters or not clusters["clusters"]:
                continue
            for cname_ in clusters["clusters"]:
                found_any = True
                detail = self.safe_call(eks.describe_cluster, name=cname_)
                if not detail:
                    continue
                c = detail["cluster"]
                logging_cfg = c.get("logging", {}).get("clusterLogging", [])
                enabled_types = [lg["types"] for lg in logging_cfg if lg.get("enabled")]
                logging_on = any(enabled_types)
                self.add(cid, cname, desc, STATUS_PASS if logging_on else STATUS_FAIL,
                         f"eks/{cname_}", f"Control plane logging enabled={logging_on}", region=region)

                vpc_cfg = c.get("resourcesVpcConfig", {})
                public = vpc_cfg.get("endpointPublicAccess", False)
                public_cidrs = vpc_cfg.get("publicAccessCidrs", [])
                open_to_world = public and "0.0.0.0/0" in public_cidrs
                self.add(cid, cname, desc, STATUS_FAIL if open_to_world else
                         (STATUS_WARN if public else STATUS_PASS),
                         f"eks/{cname_}",
                         f"Public endpoint={public}, CIDRs={public_cidrs or 'n/a'}", region=region)

                enc_cfg = c.get("encryptionConfig", [])
                secrets_encrypted = any("secrets" in ec.get("resources", []) for ec in enc_cfg)
                self.add(cid, cname, desc, STATUS_PASS if secrets_encrypted else STATUS_FAIL,
                         f"eks/{cname_}", f"Secrets envelope encryption (KMS)={secrets_encrypted}",
                         region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "eks", "No EKS clusters found in scanned regions.")

    # ---------------------------------------------------------------
    # ECS specific controls
    # ---------------------------------------------------------------
    def check_ecs(self):
        cid, cname = "ECS", "Container (ECS) task hardening"
        desc = "Privileged mode usage and plaintext secrets in task definitions."
        found_any = False
        for region in self.regions:
            ecs = boto3.client("ecs", region_name=region)
            clusters = self.safe_call(ecs.list_clusters)
            if not clusters or not clusters["clusterArns"]:
                continue
            found_any = True
            for cluster_arn in clusters["clusterArns"]:
                task_defs = self.safe_call(ecs.list_task_definitions, status="ACTIVE")
                if not task_defs:
                    continue
                for td_arn in task_defs["taskDefinitionArns"]:
                    td = self.safe_call(ecs.describe_task_definition, taskDefinition=td_arn)
                    if not td:
                        continue
                    for container in td["taskDefinition"].get("containerDefinitions", []):
                        priv = container.get("privileged", False)
                        short_name = td_arn.split("/")[-1]
                        if priv:
                            self.add(cid, cname, desc, STATUS_FAIL,
                                     f"ecs-taskdef/{short_name}",
                                     f"Container '{container.get('name')}' runs privileged=True",
                                     region=region)
                        env_secrets = [e["name"] for e in container.get("environment", [])
                                       if any(s in e["name"].upper() for s in
                                              ("SECRET", "PASSWORD", "TOKEN", "KEY"))]
                        if env_secrets:
                            self.add(cid, cname, desc, STATUS_WARN,
                                     f"ecs-taskdef/{short_name}",
                                     f"Plaintext-looking env vars (verify): {', '.join(env_secrets)}",
                                     region=region)
                    if not any(container.get("privileged") for container in
                               td["taskDefinition"].get("containerDefinitions", [])):
                        pass  # pass case rolled up implicitly by absence of FAIL findings
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "ecs", "No ECS clusters found in scanned regions.")

    # ---------------------------------------------------------------
    # EC2 hygiene (IMDSv2, public IPs)
    # ---------------------------------------------------------------
    def check_ec2(self):
        cid, cname = "A.8.20", "Network & endpoint hardening (EC2)"
        desc = "IMDSv2 enforcement and unnecessary public IP exposure."
        for region in self.regions:
            ec2 = boto3.client("ec2", region_name=region)
            instances = self.safe_call(ec2.describe_instances)
            if not instances:
                continue
            for res in instances["Reservations"]:
                for inst in res["Instances"]:
                    iid = inst["InstanceId"]
                    if inst.get("State", {}).get("Name") == "terminated":
                        continue
                    imds = inst.get("MetadataOptions", {}).get("HttpTokens")
                    imdsv2 = imds == "required"
                    self.add(cid, cname, desc, STATUS_PASS if imdsv2 else STATUS_FAIL,
                             f"ec2/{iid}", f"IMDSv2 required={imdsv2}", region=region)
                    if inst.get("PublicIpAddress"):
                        self.add(cid, cname, desc, STATUS_WARN, f"ec2/{iid}",
                                 f"Has public IP {inst['PublicIpAddress']} — confirm this is intentional.",
                                 region=region)

    # ---------------------------------------------------------------
    # ECR - container image registry hardening
    # ---------------------------------------------------------------
    def check_ecr(self):
        cid, cname = "ECR", "Container registry (ECR) hardening"
        desc = "Image scan-on-push, repository encryption, tag immutability, public exposure."
        found_any = False
        for region in self.regions:
            ecr = boto3.client("ecr", region_name=region)
            repos = self.safe_call(ecr.describe_repositories)
            if not repos or not repos.get("repositories"):
                continue
            for r in repos["repositories"]:
                found_any = True
                name = r["repositoryName"]

                scan_on_push = r.get("imageScanningConfiguration", {}).get("scanOnPush", False)
                self.add(cid, cname, desc, STATUS_PASS if scan_on_push else STATUS_FAIL,
                         f"ecr/{name}", f"Scan-on-push enabled={scan_on_push}", region=region)

                enc_type = r.get("encryptionConfiguration", {}).get("encryptionType", "AES256")
                self.add(cid, cname, desc, STATUS_PASS if enc_type == "KMS" else STATUS_WARN,
                         f"ecr/{name}",
                         f"Encryption type={enc_type} "
                         f"({'customer-managed KMS' if enc_type == 'KMS' else 'default AES256, not customer-managed'})",
                         region=region)

                immutable = r.get("imageTagMutability") == "IMMUTABLE"
                self.add(cid, cname, desc, STATUS_PASS if immutable else STATUS_WARN,
                         f"ecr/{name}", f"Tag immutability={r.get('imageTagMutability', 'MUTABLE')}",
                         region=region)

            public_repos = None  # Public ECR (ecr-public API, us-east-1 only) is opt-in; verify manually if used.
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "ecr", "No ECR repositories found in scanned regions.")

    # ---------------------------------------------------------------
    # ElastiCache - in-memory data store hardening
    # ---------------------------------------------------------------
    def check_elasticache(self):
        cid, cname = "ElastiCache", "In-memory data store (ElastiCache) hardening"
        desc = "Encryption at rest, encryption in transit, and AUTH token enforcement."
        found_any = False
        for region in self.regions:
            ec = boto3.client("elasticache", region_name=region)
            clusters = self.safe_call(ec.describe_replication_groups)
            if clusters and clusters.get("ReplicationGroups"):
                for rg in clusters["ReplicationGroups"]:
                    found_any = True
                    rg_id = rg["ReplicationGroupId"]
                    at_rest = rg.get("AtRestEncryptionEnabled", False)
                    in_transit = rg.get("TransitEncryptionEnabled", False)
                    auth_token = rg.get("AuthTokenEnabled", False)
                    self.add(cid, cname, desc, STATUS_PASS if at_rest else STATUS_FAIL,
                             f"elasticache/{rg_id}", f"Encryption at rest={at_rest}", region=region)
                    self.add(cid, cname, desc, STATUS_PASS if in_transit else STATUS_FAIL,
                             f"elasticache/{rg_id}", f"Encryption in transit={in_transit}", region=region)
                    self.add(cid, cname, desc, STATUS_PASS if auth_token else STATUS_WARN,
                             f"elasticache/{rg_id}", f"AUTH token enabled={auth_token}", region=region)

            # Standalone (non-replication-group) clusters, e.g. single-node Memcached/Redis
            single = self.safe_call(ec.describe_cache_clusters)
            if single and single.get("CacheClusters"):
                for c in single["CacheClusters"]:
                    if c.get("ReplicationGroupId"):
                        continue  # already covered above
                    found_any = True
                    cid_name = c["CacheClusterId"]
                    engine = c.get("Engine", "unknown")
                    self.add(cid, cname, desc, STATUS_INFO, f"elasticache/{cid_name}",
                             f"Standalone {engine} cluster — verify encryption manually "
                             f"(not exposed on single-node cache cluster API).", region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "elasticache",
                     "No ElastiCache clusters found in scanned regions.")

    # ---------------------------------------------------------------
    # RDS - expanded hardening beyond encryption/backup (already in A.8.24 / A.8.13)
    # ---------------------------------------------------------------
    def check_rds_hardening(self):
        cid, cname = "RDS", "Relational database (RDS) hardening"
        desc = "Public accessibility, deletion protection, and IAM database authentication."
        found_any = False
        for region in self.regions:
            rds = boto3.client("rds", region_name=region)
            dbs = self.safe_call(rds.describe_db_instances)
            if not dbs or not dbs.get("DBInstances"):
                continue
            for db in dbs["DBInstances"]:
                found_any = True
                dbid = db["DBInstanceIdentifier"]
                public = db.get("PubliclyAccessible", False)
                self.add(cid, cname, desc, STATUS_FAIL if public else STATUS_PASS,
                         f"rds/{dbid}", f"Publicly accessible={public}", region=region)

                del_protect = db.get("DeletionProtection", False)
                self.add(cid, cname, desc, STATUS_PASS if del_protect else STATUS_WARN,
                         f"rds/{dbid}", f"Deletion protection={del_protect}", region=region)

                iam_auth = db.get("IAMDatabaseAuthenticationEnabled", False)
                self.add(cid, cname, desc, STATUS_PASS if iam_auth else STATUS_INFO,
                         f"rds/{dbid}",
                         f"IAM database authentication={iam_auth} "
                         f"(recommended over long-lived DB passwords where the engine supports it)",
                         region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "rds", "No RDS instances found in scanned regions.")

    # ---------------------------------------------------------------
    # DynamoDB - encryption and point-in-time recovery
    # ---------------------------------------------------------------
    def check_dynamodb(self):
        cid, cname = "DynamoDB", "DynamoDB table hardening"
        desc = "Encryption at rest (customer-managed vs default) and point-in-time recovery."
        found_any = False
        for region in self.regions:
            ddb = boto3.client("dynamodb", region_name=region)
            tables = self.safe_call(ddb.list_tables)
            if not tables or not tables.get("TableNames"):
                continue
            for tname in tables["TableNames"]:
                found_any = True
                detail = self.safe_call(ddb.describe_table, TableName=tname)
                if detail:
                    sse = detail["Table"].get("SSEDescription", {})
                    sse_type = sse.get("SSEType", "AES256 (AWS owned key, default)")
                    self.add(cid, cname, desc,
                             STATUS_PASS if sse_type == "KMS" else STATUS_WARN,
                             f"dynamodb/{tname}", f"Encryption type={sse_type}", region=region)

                pitr = self.safe_call(ddb.describe_continuous_backups, TableName=tname)
                if pitr:
                    status = pitr["ContinuousBackupsDescription"].get(
                        "PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus", "DISABLED")
                    self.add(cid, cname, desc, STATUS_PASS if status == "ENABLED" else STATUS_WARN,
                             f"dynamodb/{tname}", f"Point-in-time recovery={status}", region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "dynamodb",
                     "No DynamoDB tables found in scanned regions.")

    # ---------------------------------------------------------------
    # Lambda - env var encryption and function URL exposure
    # ---------------------------------------------------------------
    def check_lambda(self):
        cid, cname = "Lambda", "Lambda function hardening"
        desc = "Environment variable encryption (customer KMS) and public function URLs."
        found_any = False
        for region in self.regions:
            lam = boto3.client("lambda", region_name=region)
            fns = self.safe_call(lam.list_functions)
            if not fns or not fns.get("Functions"):
                continue
            for fn in fns["Functions"]:
                found_any = True
                fname = fn["FunctionName"]
                has_env = bool(fn.get("Environment", {}).get("Variables"))
                kms_key = fn.get("KMSKeyArn")
                if has_env:
                    self.add(cid, cname, desc, STATUS_PASS if kms_key else STATUS_WARN,
                             f"lambda/{fname}",
                             f"Env vars present, customer KMS key={'set' if kms_key else 'not set (AWS-owned default key)'}",
                             region=region)

                url_cfg = None
                try:
                    url_cfg = lam.get_function_url_config(FunctionName=fname)
                except ClientError as e:
                    if e.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                        self.errors.append(f"lambda.get_function_url_config({fname}): {e}")
                except BotoCoreError:
                    pass
                if url_cfg:
                    auth_type = url_cfg.get("AuthType", "NONE")
                    self.add(cid, cname, desc, STATUS_FAIL if auth_type == "NONE" else STATUS_PASS,
                             f"lambda/{fname}",
                             f"Function URL enabled, AuthType={auth_type} "
                             f"({'PUBLIC — anyone with the URL can invoke it' if auth_type == 'NONE' else 'IAM-authenticated'})",
                             region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "lambda",
                     "No Lambda functions found in scanned regions.")

    # ---------------------------------------------------------------
    # SQS / SNS - messaging encryption at rest
    # ---------------------------------------------------------------
    def check_messaging(self):
        cid, cname = "SQS/SNS", "Messaging (SQS/SNS) encryption"
        desc = "Server-side encryption at rest on queues and topics."
        found_any = False
        for region in self.regions:
            sqs = boto3.client("sqs", region_name=region)
            queues = self.safe_call(sqs.list_queues)
            if queues and queues.get("QueueUrls"):
                for qurl in queues["QueueUrls"]:
                    found_any = True
                    qname = qurl.rsplit("/", 1)[-1]
                    attrs = self.safe_call(sqs.get_queue_attributes, QueueUrl=qurl,
                                            AttributeNames=["KmsMasterKeyId", "SqsManagedSseEnabled"])
                    if attrs:
                        a = attrs.get("Attributes", {})
                        encrypted = bool(a.get("KmsMasterKeyId")) or a.get("SqsManagedSseEnabled") == "true"
                        self.add(cid, cname, desc, STATUS_PASS if encrypted else STATUS_FAIL,
                                 f"sqs/{qname}", f"Encryption at rest={encrypted}", region=region)

            sns = boto3.client("sns", region_name=region)
            topics = self.safe_call(sns.list_topics)
            if topics and topics.get("Topics"):
                for t in topics["Topics"]:
                    found_any = True
                    tarn = t["TopicArn"]
                    tname = tarn.rsplit(":", 1)[-1]
                    attrs = self.safe_call(sns.get_topic_attributes, TopicArn=tarn)
                    if attrs:
                        encrypted = bool(attrs.get("Attributes", {}).get("KmsMasterKeyId"))
                        self.add(cid, cname, desc, STATUS_PASS if encrypted else STATUS_WARN,
                                 f"sns/{tname}", f"Encryption at rest={encrypted}", region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "sqs-sns",
                     "No SQS queues or SNS topics found in scanned regions.")

    # ---------------------------------------------------------------
    # EFS - file system encryption
    # ---------------------------------------------------------------
    def check_efs(self):
        cid, cname = "EFS", "Elastic File System encryption"
        desc = "Encryption at rest on EFS file systems."
        found_any = False
        for region in self.regions:
            efs = boto3.client("efs", region_name=region)
            fss = self.safe_call(efs.describe_file_systems)
            if not fss or not fss.get("FileSystems"):
                continue
            for fs in fss["FileSystems"]:
                found_any = True
                fsid = fs["FileSystemId"]
                encrypted = fs.get("Encrypted", False)
                self.add(cid, cname, desc, STATUS_PASS if encrypted else STATUS_FAIL,
                         f"efs/{fsid}", f"Encrypted={encrypted}", region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "efs",
                     "No EFS file systems found in scanned regions.")

    # ---------------------------------------------------------------
    # Secrets Manager - rotation
    # ---------------------------------------------------------------
    def check_secrets_manager(self):
        cid, cname = "SecretsManager", "Secrets Manager rotation"
        desc = "Automatic rotation status on stored secrets."
        found_any = False
        for region in self.regions:
            sm = boto3.client("secretsmanager", region_name=region)
            secrets = self.safe_call(sm.list_secrets)
            if not secrets or not secrets.get("SecretList"):
                continue
            for s in secrets["SecretList"]:
                found_any = True
                sname = s["Name"]
                rotation = s.get("RotationEnabled", False)
                self.add(cid, cname, desc, STATUS_PASS if rotation else STATUS_WARN,
                         f"secretsmanager/{sname}", f"Rotation enabled={rotation}", region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "secretsmanager",
                     "No Secrets Manager secrets found in scanned regions.")

    # ---------------------------------------------------------------
    # ACM - certificate expiry
    # ---------------------------------------------------------------
    def check_acm(self):
        cid, cname = "ACM", "TLS certificate expiry (ACM)"
        desc = "Certificates expiring soon or already expired."
        found_any = False
        for region in self.regions:
            acm = boto3.client("acm", region_name=region)
            certs = self.safe_call(acm.list_certificates)
            if not certs or not certs.get("CertificateSummaryList"):
                continue
            for c in certs["CertificateSummaryList"]:
                found_any = True
                arn = c["CertificateArn"]
                domain = c.get("DomainName", arn.split("/")[-1])
                detail = self.safe_call(acm.describe_certificate, CertificateArn=arn)
                if not detail:
                    continue
                not_after = detail["Certificate"].get("NotAfter")
                if not_after:
                    days_left = (not_after - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        status, note = STATUS_FAIL, f"EXPIRED {abs(days_left)} day(s) ago"
                    elif days_left <= 30:
                        status, note = STATUS_WARN, f"expires in {days_left} day(s)"
                    else:
                        status, note = STATUS_PASS, f"expires in {days_left} day(s)"
                    self.add(cid, cname, desc, status, f"acm/{domain}", note, region=region)
        if not found_any:
            self.add(cid, cname, desc, STATUS_INFO, "acm",
                     "No ACM certificates found in scanned regions.")

    # ---------------------------------------------------------------
    def run_all(self):
        self.check_identity()
        checks = [
            self.check_iam,
            self.check_crypto,
            self.check_monitoring,
            self.check_config_recorder,
            self.check_data_leakage,
            self.check_backup,
            self.check_eks,
            self.check_ecs,
            self.check_ec2,
            self.check_ecr,
            self.check_elasticache,
            self.check_rds_hardening,
            self.check_dynamodb,
            self.check_lambda,
            self.check_messaging,
            self.check_efs,
            self.check_secrets_manager,
            self.check_acm,
        ]
        for check in checks:
            try:
                check()
            except Exception:
                self.errors.append(f"{check.__name__} crashed:\n{traceback.format_exc()}")


# ---------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------
STATUS_META = {
    STATUS_PASS: ("#16a34a", "PASS"),
    STATUS_WARN: ("#d97706", "WARN"),
    STATUS_FAIL: ("#dc2626", "FAIL"),
    STATUS_INFO: ("#64748b", "INFO"),
}

# Remediation guidance per control — shown whenever a control has any
# WARN/FAIL finding. Keep these short and actionable; the "resource"
# column in the table already tells you exactly which asset to fix.
REMEDIATION = {
    "A.5.15/A.5.17": [
        "Enable MFA on the root account and every IAM user immediately "
        "(<code>aws iam enable-mfa-device</code> or console → Security credentials).",
        "Set an account password policy: min length 14, symbols+numbers required, "
        "max age 90 days (<code>aws iam update-account-password-policy</code>).",
        "Rotate or deactivate access keys unused for 90+ days; prefer IAM Identity "
        "Center / SSO over long-lived IAM user keys entirely.",
    ],
    "A.8.24": [
        "Turn on EBS encryption-by-default per region: "
        "<code>aws ec2 enable-ebs-encryption-by-default --region &lt;region&gt;</code>.",
        "Re-create any unencrypted EBS volume via snapshot → copy with encryption → "
        "new volume (in-place encryption isn't supported).",
        "Enable RDS storage encryption at creation time (cannot be toggled on an "
        "existing instance — snapshot, copy with encryption enabled, restore).",
        "Add default SSE-KMS or SSE-S3 encryption to every S3 bucket: "
        "<code>aws s3api put-bucket-encryption</code>.",
        "Enable automatic annual rotation on customer-managed KMS keys: "
        "<code>aws kms enable-key-rotation --key-id &lt;id&gt;</code>.",
    ],
    "A.8.16": [
        "Create a multi-region CloudTrail trail with log file validation enabled "
        "and delivery to a dedicated, access-restricted log bucket.",
        "Enable GuardDuty in every in-scope region: "
        "<code>aws guardduty create-detector --enable</code>.",
        "Enable VPC Flow Logs on every VPC, delivered to CloudWatch Logs or S3 "
        "with a defined retention period.",
    ],
    "A.8.9": [
        "Enable an AWS Config configuration recorder in every in-scope region and "
        "confirm it's actively recording (a recorder can exist but be stopped).",
        "Attach the AWS Config managed conformance pack for your control set so "
        "drift is flagged automatically going forward.",
    ],
    "A.8.12": [
        "Enable S3 Block Public Access at the account level, then per-bucket where "
        "an exception is genuinely required: "
        "<code>aws s3api put-public-access-block</code>.",
        "Remove 0.0.0.0/0 ingress on sensitive ports (22, 3389, DB ports) from "
        "security groups; restrict to a bastion/VPN CIDR or use SSM Session Manager "
        "instead of open SSH/RDP.",
    ],
    "A.8.13": [
        "Set RDS <code>BackupRetentionPeriod</code> to at least 7 days (30 for "
        "production/PCI scope): <code>aws rds modify-db-instance --backup-retention-period 7</code>.",
        "Create an AWS Backup plan covering EBS, RDS, and EFS with a documented "
        "schedule and retention that matches your ISMS backup policy.",
    ],
    "A.8.20": [
        "Enforce IMDSv2 account-wide: "
        "<code>aws ec2 modify-instance-metadata-options --http-tokens required</code> "
        "per instance, or set as the default for new launches via launch templates.",
        "Review every instance with a public IP — move non-public-facing workloads "
        "behind a NAT gateway/private subnet, or justify and document the exception.",
    ],
    "EKS": [
        "Enable all control plane log types (api, audit, authenticator, "
        "controllerManager, scheduler): "
        "<code>aws eks update-cluster-config --logging</code>.",
        "Restrict the public API endpoint to known CIDRs, or disable public access "
        "entirely and reach the cluster via VPN/bastion/private endpoint.",
        "Enable envelope encryption of Kubernetes secrets with a KMS key: "
        "<code>aws eks associate-encryption-config</code> (cannot be added post-hoc "
        "for existing clusters without this step; plan a migration if missing).",
    ],
    "ECS": [
        "Remove <code>privileged: true</code> from task definitions unless there is "
        "a documented, reviewed reason (e.g. Docker-in-Docker build runners).",
        "Move any secret-like environment variables into Secrets Manager or SSM "
        "Parameter Store and reference them via the task definition's "
        "<code>secrets</code> block instead of <code>environment</code>.",
    ],
    "ECR": [
        "Enable scan-on-push on every repository: "
        "<code>aws ecr put-image-scanning-configuration --scan-on-push</code>.",
        "Switch repository encryption from the default AES256 to a customer-managed "
        "KMS key where compliance requires key-level access control/rotation: "
        "set <code>encryptionConfiguration</code> at repository creation (cannot be "
        "changed on an existing repo — create new, re-push images, retire old one).",
        "Set tag immutability to <code>IMMUTABLE</code> so a tag can't be silently "
        "overwritten after a security review approved it: "
        "<code>aws ecr put-image-tag-mutability --image-tag-mutability IMMUTABLE</code>.",
    ],
    "ElastiCache": [
        "Enable at-rest and in-transit encryption — for Redis this requires "
        "recreating the replication group with <code>AtRestEncryptionEnabled</code> "
        "and <code>TransitEncryptionEnabled</code> set (not toggleable in-place).",
        "Set an AUTH token (Redis) or configure RBAC user groups so the cache isn't "
        "reachable by anything that can merely reach the network path.",
        "Confirm standalone/single-node clusters flagged INFO are encrypted — this "
        "tool can't read that setting from the single-cluster API; check the console "
        "or migrate to a replication group where it's directly queryable.",
    ],
    "RDS": [
        "Set <code>PubliclyAccessible=false</code> on any instance that doesn't need "
        "a public endpoint: <code>aws rds modify-db-instance --no-publicly-accessible</code>.",
        "Enable deletion protection on production databases: "
        "<code>aws rds modify-db-instance --deletion-protection</code>.",
        "Consider IAM database authentication for engines that support it (MySQL/"
        "PostgreSQL RDS, Aurora) to avoid long-lived DB passwords entirely.",
    ],
    "DynamoDB": [
        "Switch table encryption from the default AWS-owned key to a customer-managed "
        "KMS key where compliance requires key-level control/rotation: "
        "<code>aws dynamodb update-table --sse-specification Enabled=true,SSEType=KMS,KMSMasterKeyId=&lt;key&gt;</code>.",
        "Enable point-in-time recovery on tables holding data you can't afford to lose: "
        "<code>aws dynamodb update-continuous-backups --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true</code>.",
    ],
    "Lambda": [
        "Set a customer-managed KMS key for environment variable encryption on "
        "functions carrying secrets in env vars: "
        "<code>aws lambda update-function-configuration --kms-key-arn &lt;key-arn&gt;</code> "
        "(prefer Secrets Manager/SSM references over env vars entirely where possible).",
        "Switch any Function URL from <code>AuthType=NONE</code> to <code>AWS_IAM</code> "
        "unless the function is genuinely meant to be publicly invokable — a public "
        "Function URL bypasses API Gateway auth entirely.",
    ],
    "SQS/SNS": [
        "Enable SSE on SQS queues — SQS-managed SSE is free and one flag: "
        "<code>aws sqs set-queue-attributes --attributes SqsManagedSseEnabled=true</code>, "
        "or set a KMS key for customer-managed control.",
        "Set a KMS key on SNS topics carrying sensitive payloads: "
        "<code>aws sns set-topic-attributes --attribute-name KmsMasterKeyId --attribute-value &lt;key&gt;</code>.",
    ],
    "EFS": [
        "EFS encryption can only be set at creation time — for an existing "
        "unencrypted file system, create a new encrypted one and migrate data with "
        "AWS DataSync or <code>rsync</code>, then cut over and retire the old one.",
    ],
    "SecretsManager": [
        "Enable automatic rotation on secrets that don't have it, especially "
        "database credentials: <code>aws secretsmanager rotate-secret --rotation-lambda-arn &lt;arn&gt; "
        "--rotation-rules AutomaticallyAfterDays=90</code>.",
    ],
    "ACM": [
        "Renew or replace certificates expiring within 30 days before they lapse "
        "and cause an outage or downgrade to an unencrypted endpoint.",
        "For ACM-issued certs on DNS validation, confirm the validation CNAME "
        "record still exists — auto-renewal silently fails if it was removed.",
    ],
}


def render_html(auditor: Auditor, out_path: str):
    controls = sorted(auditor.results.values(), key=lambda c: c.control_id)
    total = len(controls)
    passed = sum(1 for c in controls if c.rollup_status == STATUS_PASS)
    warned = sum(1 for c in controls if c.rollup_status == STATUS_WARN)
    failed = sum(1 for c in controls if c.rollup_status == STATUS_FAIL)

    rows = []
    for c in controls:
        color, label = STATUS_META[c.rollup_status]
        finding_rows = "".join(
            f'<tr><td class="mono">{f.resource}</td>'
            f'<td><span class="pill" style="background:{STATUS_META[f.status][0]}">{STATUS_META[f.status][1]}</span></td>'
            f'<td>{f.detail}</td><td class="mono">{f.region or "-"}</td></tr>'
            for f in c.findings
        )
        remediation_html = ""
        if c.rollup_status in (STATUS_FAIL, STATUS_WARN) and c.control_id in REMEDIATION:
            items = "".join(f"<li>{step}</li>" for step in REMEDIATION[c.control_id])
            remediation_html = f"""
          <div class="remediation">
            <div class="remediation-title">How to fix</div>
            <ul>{items}</ul>
          </div>"""

        rows.append(f"""
        <details {"open" if c.rollup_status == STATUS_FAIL else ""}>
          <summary>
            <span class="pill" style="background:{color}">{label}</span>
            <strong>{c.control_id}</strong> — {c.control_name}
          </summary>
          <p class="desc">{c.description}</p>
          <table>
            <thead><tr><th>Resource</th><th>Status</th><th>Evidence</th><th>Region</th></tr></thead>
            <tbody>{finding_rows}</tbody>
          </table>
          {remediation_html}
        </details>""")

    errors_html = ""
    if auditor.errors:
        items = "".join(f"<li class='mono'>{e.splitlines()[0]}</li>" for e in auditor.errors[:30])
        errors_html = f"""
        <details>
          <summary><span class="pill" style="background:#64748b">INFO</span>
          <strong>{len(auditor.errors)} API call(s) skipped</strong> (permissions or region availability)</summary>
          <ul>{items}</ul>
        </details>"""

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>ISO 27001 Evidence Report — {auditor.account_id or "unknown account"}</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ background:#0b0f17; color:#e2e8f0; font-family: ui-sans-serif, system-ui, sans-serif; margin:0; padding:2rem; }}
  h1 {{ font-size:1.4rem; margin-bottom:0.2rem; }}
  .meta {{ color:#94a3b8; font-size:0.85rem; margin-bottom:1.5rem; }}
  .summary {{ display:flex; gap:1rem; margin-bottom:2rem; flex-wrap:wrap; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:1rem 1.5rem; min-width:120px; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }}
  .card .lbl {{ color:#94a3b8; font-size:0.8rem; text-transform:uppercase; letter-spacing:0.04em; }}
  details {{ background:#111827; border:1px solid #1f2937; border-radius:10px; margin-bottom:0.6rem; padding:0.7rem 1rem; }}
  summary {{ cursor:pointer; font-size:0.95rem; display:flex; align-items:center; gap:0.6rem; }}
  .desc {{ color:#94a3b8; font-size:0.85rem; margin:0.5rem 0 0.8rem 0; }}
  .pill {{ color:#0b0f17; font-weight:700; font-size:0.7rem; padding:0.15rem 0.5rem; border-radius:999px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.82rem; margin-top:0.5rem; }}
  th, td {{ text-align:left; padding:0.4rem 0.6rem; border-bottom:1px solid #1f2937; }}
  th {{ color:#94a3b8; font-weight:600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:0.78rem; }}
  ul {{ font-size:0.8rem; color:#94a3b8; }}
  .remediation {{ background:#1c1508; border:1px solid #78350f; border-radius:8px;
                   padding:0.7rem 1rem; margin-top:0.8rem; }}
  .remediation-title {{ color:#fbbf24; font-weight:700; font-size:0.8rem;
                         text-transform:uppercase; letter-spacing:0.04em; margin-bottom:0.4rem; }}
  .remediation ul {{ margin:0; padding-left:1.1rem; color:#e2e8f0; font-size:0.85rem; }}
  .remediation li {{ margin-bottom:0.35rem; }}
  .remediation code {{ background:#0b0f17; padding:0.1rem 0.35rem; border-radius:4px;
                        font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:0.78rem; }}
</style></head>
<body>
  <h1>ISO 27001:2022 Annex A — Evidence Report</h1>
  <div class="meta">Account: {auditor.account_id or "unknown"} &nbsp;|&nbsp;
    Regions scanned: {", ".join(auditor.regions)} &nbsp;|&nbsp;
    Generated: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</div>
  <div class="summary">
    <div class="card"><div class="num">{total}</div><div class="lbl">Controls checked</div></div>
    <div class="card"><div class="num" style="color:#16a34a">{passed}</div><div class="lbl">Pass</div></div>
    <div class="card"><div class="num" style="color:#d97706">{warned}</div><div class="lbl">Warn</div></div>
    <div class="card"><div class="num" style="color:#dc2626">{failed}</div><div class="lbl">Fail</div></div>
  </div>
  {"".join(rows)}
  {errors_html}
</body></html>"""
    with open(out_path, "w") as f:
        f.write(html)


def render_json(auditor: Auditor, out_path: str):
    data = {
        "account_id": auditor.account_id,
        "regions": auditor.regions,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "controls": [
            {
                "control_id": c.control_id,
                "control_name": c.control_name,
                "description": c.description,
                "status": c.rollup_status,
                "remediation": REMEDIATION.get(c.control_id, []) if c.rollup_status in
                               (STATUS_FAIL, STATUS_WARN) else [],
                "findings": [
                    {
                        "resource": f.resource,
                        "status": f.status,
                        "detail": f.detail,
                        "region": f.region,
                    }
                    for f in c.findings
                ],
            }
            for c in sorted(auditor.results.values(), key=lambda c: c.control_id)
        ],
        "skipped_calls": auditor.errors,
    }
    with open(out_path, "w") as f:
        json.dump(data, f, indent=2)


def main():
    ap = argparse.ArgumentParser(description="ISO 27001 AWS evidence auditor")
    ap.add_argument("--regions", default="us-east-1",
                     help="Comma-separated AWS regions to scan, e.g. us-east-1,eu-central-1")
    ap.add_argument("--out", default="./iso27001-report", help="Output directory")
    ap.add_argument("--s3-bucket", default=None,
                     help="Optional. Push the report to this S3 bucket after generating it. "
                          "If omitted, you'll be asked interactively (skip by pressing Enter).")
    ap.add_argument("--s3-prefix", default="iso27001",
                     help="Top-level folder/prefix inside the bucket (default: iso27001).")
    ap.add_argument("--s3-region", default=None,
                     help="AWS region to use for the S3 push (upload + presign). "
                          "Defaults to the first region in --regions if not given — "
                          "pass this explicitly if your bucket lives in a different "
                          "region than what you're auditing.")
    ap.add_argument("--presign-expiry", type=int, default=3600,
                     help="Seconds the presigned URL stays valid, if generated (default: 3600).")
    ap.add_argument("--no-presign", action="store_true",
                     help="Upload to S3 but skip generating a presigned URL.")
    args = ap.parse_args()

    regions = [r.strip() for r in args.regions.split(",") if r.strip()]

    os.makedirs(args.out, exist_ok=True)

    auditor = Auditor(regions)
    print(f"Scanning account across regions: {regions} ...")
    auditor.run_all()

    html_path = os.path.join(args.out, "iso27001-report.html")
    json_path = os.path.join(args.out, "iso27001-report.json")
    render_html(auditor, html_path)
    render_json(auditor, json_path)

    fail_count = sum(1 for c in auditor.results.values() if c.rollup_status == STATUS_FAIL)
    print(f"Done. {len(auditor.results)} controls checked, {fail_count} failing.")
    print(f"HTML report: {html_path}")
    print(f"JSON report: {json_path}")
    if auditor.errors:
        print(f"({len(auditor.errors)} API calls skipped — likely missing permissions or region mismatch. "
              f"See report for details.)")

    # ---- Optional S3 push -------------------------------------------------
    bucket = args.s3_bucket
    if bucket is None and sys.stdin.isatty():
        print()
        answer = input("Push this report to an S3 bucket? Completely optional — "
                        "press Enter to skip [y/N]: ").strip().lower()
        if answer == "y":
            bucket = input("S3 bucket name: ").strip() or None

    if bucket:
        s3_region = args.s3_region or regions[0]
        push_to_s3(bucket, args.s3_prefix, html_path, json_path, s3_region,
                   presign=not args.no_presign, expiry=args.presign_expiry)
    else:
        print("Skipping S3 push (no bucket given). Report is available locally only.")

    sys.exit(1 if fail_count > 0 else 0)


S3_REQUIRED_PERMISSIONS_BANNER = """
============================================================
 S3 PUSH — REQUIRED PERMISSIONS (read-only auditor + this)
============================================================
This step is completely optional and separate from the
read-only audit permissions above. Uses the 'aws' CLI directly
(same credentials/role the script itself is running as), so the
role/user ALSO needs:

  - s3:PutObject   (upload the html + json report files)
  - s3:GetObject   (needed for the presigned URL, since that's
                    what 'aws s3 presign' signs against)

Example minimal IAM policy (scope the Resource to your bucket):

  {{
    "Version": "2012-10-17",
    "Statement": [
      {{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject"],
        "Resource": "arn:aws:s3:::{bucket}/{prefix}/*"
      }}
    ]
  }}

The bucket itself should NOT be public — keep Block Public
Access on. Sharing happens via a private, expiring presigned
URL, not a public bucket policy.
============================================================
"""


def push_to_s3(bucket, prefix, html_path, json_path, region, presign=True, expiry=3600):
    """Upload the report to S3 and presign it, using the same 'aws' CLI
    commands you'd type by hand — no boto3 client juggling, no credential
    freezing, nothing clever. Whatever region you pass in (the same one
    you gave --regions, or the bucket's own region if you know it) is the
    region used for BOTH the upload and the presign command, so there's
    no chance of the two disagreeing.

    Entirely optional — any failure here is reported but never crashes the
    audit itself (the local report is already saved by this point)."""
    print(S3_REQUIRED_PERMISSIONS_BANNER.format(bucket=bucket, prefix=prefix))

    import subprocess
    import shutil

    if shutil.which("aws") is None:
        print("[S3] The 'aws' CLI isn't installed on this machine — can't push. "
              "Report was still saved locally. Install it (e.g. 'pip install awscli "
              "--break-system-packages' or your package manager) and re-run with "
              "--s3-bucket to push after the fact.")
        return

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    folder = f"{prefix.strip('/')}/report/{timestamp}"
    html_key = f"{folder}/iso27001-report.html"
    json_key = f"{folder}/iso27001-report.json"

    def run(cmd, label):
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[S3] {label} failed (region: {region}):\n{result.stderr.strip()}")
            return None
        return result.stdout.strip()

    # Upload both files with the exact same --region you gave.
    if run(["aws", "s3", "cp", html_path, f"s3://{bucket}/{html_key}",
            "--region", region, "--content-type", "text/html"], "Upload of html report") is None:
        return
    if run(["aws", "s3", "cp", json_path, f"s3://{bucket}/{json_key}",
            "--region", region, "--content-type", "application/json"], "Upload of json report") is None:
        return

    print(f"[S3] Pushed report to s3://{bucket}/{folder}/  (region: {region})")

    if not presign:
        return

    # Presign with the exact same --region — this is the command that
    # worked when run by hand, so the script now runs that literal command.
    url = run(["aws", "s3", "presign", f"s3://{bucket}/{html_key}",
               "--expires-in", str(expiry), "--region", region], "Presign")
    if url is None:
        return

    print(f"[S3] Private presigned link (expires in {expiry}s, do not treat as public): {url}")
    print(f"[S3] Use the FULL link above including everything after '?' — "
          f"opening the bare object URL without the signature query string will fail "
          f"with an auth error, since the bucket has no public access.")

    # A real <a href> avoids any terminal line-wrap issue when opening the link.
    link_file = os.path.join(os.path.dirname(html_path) or ".", "open-report-link.html")
    with open(link_file, "w") as f:
        f.write(f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Open ISO 27001 report</title>
<style>
  body {{ background:#0b0f17; color:#e2e8f0; font-family: ui-sans-serif, system-ui, sans-serif;
          display:flex; align-items:center; justify-content:center; height:100vh; margin:0; }}
  a {{ background:#2563eb; color:white; padding:0.9rem 1.6rem; border-radius:8px;
       text-decoration:none; font-size:1rem; }}
  a:hover {{ background:#1d4ed8; }}
  .wrap {{ text-align:center; }}
  .expiry {{ color:#94a3b8; font-size:0.8rem; margin-top:0.8rem; }}
</style></head>
<body><div class="wrap">
  <a href="{url}">Open ISO 27001 report</a>
  <div class="expiry">Link expires in {expiry}s from generation — re-run with --s3-bucket to refresh.</div>
</div></body></html>""")
    print(f"[S3] Also wrote a clickable link file: {link_file}")
    print(f"[S3] Copy that file to your machine (scp) and open it there.")


if __name__ == "__main__":
    main()
