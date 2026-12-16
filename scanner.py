from datetime import datetime, timezone
from botocore.exceptions import ClientError, NoCredentialsError, BotoCoreError

def finding(resource_type, resource_id, title, severity, description, recommendation, rule_id):
    return {
        "resource_type": resource_type, "resource_id": str(resource_id),
        "title": title, "severity": severity, "description": description,
        "recommendation": recommendation, "rule_id": rule_id,
        "detected_at": datetime.now(timezone.utc).isoformat()
    }



def demo_scan():
    resources = {
        "s3_buckets": 5,
        "iam_users": 6,
        "ec2_instances": 4,
        "security_groups": 5,
        "rds_instances": 3,
        "ebs_volumes": 5,
        "cloudtrail_trails": 2
    }

    findings = [
        finding("S3", "demo-public-assets",
                "S3 public access enabled", "Critical",
                "Bucket is publicly accessible.",
                "Enable S3 Block Public Access.",
                "S3-001"),

        finding("Security Group", "sg-demo-ssh",
                "SSH exposed to internet", "Critical",
                "Port 22 is open to 0.0.0.0/0.",
                "Restrict SSH access to trusted IP addresses.",
                "SG-001"),

        finding("RDS", "demo-database",
                "RDS publicly accessible", "Critical",
                "Database allows public network access.",
                "Disable public accessibility and use private networking.",
                "RDS-001"),

        finding("IAM", "demo-admin-policy",
                "Wildcard IAM permissions", "High",
                "Policy grants unrestricted permissions.",
                "Apply least privilege permissions.",
                "IAM-001"),

        finding("CloudTrail", "demo-trail",
                "CloudTrail logging disabled", "High",
                "Logging is not confirmed for the demo account.",
                "Enable CloudTrail logging.",
                "CT-001"),

        finding("EBS", "vol-demo-002",
                "EBS encryption disabled", "Medium",
                "Volume is not encrypted.",
                "Enable EBS encryption.",
                "EBS-001"),

        finding("S3", "demo-backup",
                "S3 encryption disabled", "Medium",
                "Default encryption is not enabled in this demo scenario.",
                "Enable server-side encryption.",
                "S3-002"),

        finding("S3", "demo-archive",
                "S3 versioning disabled", "Low",
                "Bucket versioning is disabled.",
                "Enable S3 versioning.",
                "S3-003"),

        finding("IAM", "demo-root-account",
                "Root account MFA disabled", "Critical",
                "MFA is not enabled in this demo scenario.",
                "Enable MFA for the AWS root account.",
                "IAM-002"),

        finding("IAM", "demo-password-policy",
                "Weak password policy", "High",
                "Password policy does not meet recommended standards.",
                "Configure a strong password policy.",
                "IAM-003"),

        finding("Security Group", "sg-demo-db",
                "Database port exposed publicly", "Critical",
                "Database port is accessible from the internet.",
                "Restrict database access to trusted networks.",
                "SG-002"),

        finding("IAM", "demo-unused-user",
                "Potential unused IAM user", "Medium",
                "Demo user has no recent activity recorded.",
                "Review account activity and remove unnecessary access.",
                "IAM-004"),

        finding("EC2", "i-demo-monitor",
                "EC2 monitoring not enabled", "Low",
                "Detailed monitoring is disabled.",
                "Enable detailed monitoring where required.",
                "EC2-001"),

        finding("Security Group", "sg-demo-default",
                "Default security group requires review", "Medium",
                "Default security group has demo rules requiring review.",
                "Remove unnecessary inbound and outbound rules.",
                "SG-003"),

        finding("RDS", "demo-db-02",
                "RDS encryption disabled", "High",
                "Database storage encryption is disabled.",
                "Enable RDS storage encryption.",
                "RDS-002"),

        finding("CloudTrail", "demo-trail-02",
                "Log file validation disabled", "Medium",
                "CloudTrail log validation is disabled in this scenario.",
                "Enable log file integrity validation.",
                "CT-002"),

        finding("S3", "demo-public-acl",
                "Public S3 ACL detected", "High",
                "A public access control list is configured.",
                "Remove public ACL permissions.",
                "S3-004"),

        finding("IAM", "demo-old-key",
                "Inactive access key requires review", "Low",
                "Demo access key has not been used recently.",
                "Review and deactivate unnecessary access keys.",
                "IAM-005"),

        finding("Security Group", "sg-demo-http",
                "Unrestricted HTTP access", "Medium",
                "HTTP port 80 is open to the internet.",
                "Use HTTPS and restrict access where appropriate.",
                "SG-004"),

        finding("EBS Snapshot", "snap-demo-001",
                "Public EBS snapshot", "Critical",
                "Snapshot is publicly shared in this demo scenario.",
                "Remove public sharing and restrict snapshot permissions.",
                "EBS-002")
    ]

    return resources, findings, "DEMO-ACCOUNT"

 

def run_scan(mode="demo", region="us-east-1"):
    if mode == "demo":
        resources, findings, account = demo_scan()
        return findings, resources, account
    if mode != "aws":
        raise ValueError("Unknown scan mode.")
    try:
        import boto3
        session = boto3.Session(region_name=region)
        sts = session.client("sts")
        account = sts.get_caller_identity().get("Account", "unknown")
        findings, resources = [], {}
        s3 = session.client("s3")
        buckets = s3.list_buckets().get("Buckets", [])
        resources["s3_buckets"] = len(buckets)
        for bucket in buckets:
            name = bucket["Name"]
            try:
                pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                public_blocked = all(pab.get(k, False) for k in (
                    "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "")
                public_blocked = False if code in ("NoSuchPublicAccessBlockConfiguration", "AccessDenied") else True
            try:
                policy_status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
            except ClientError:
                policy_status = False
            if not public_blocked or policy_status:
                findings.append(finding("S3", name, "Review S3 public access configuration",
                    "Critical" if policy_status else "High",
                    "Bucket policy is public or all S3 Block Public Access protections are not enabled.",
                    "Enable all four Block Public Access settings and remove unintended public bucket policies.", "S3-001"))

        iam = session.client("iam")
        users = iam.list_users().get("Users", [])
        resources["iam_users"] = len(users)
        # Conservative heuristic: report attached/inline policies with wildcard action/resource for review.
        for user in users:
            uname = user["UserName"]
            policies = iam.list_user_policies(UserName=uname).get("PolicyNames", [])
            for pname in policies:
                doc = iam.get_user_policy(UserName=uname, PolicyName=pname).get("PolicyDocument", {})
                for stmt in doc.get("Statement", []):
                    if stmt.get("Effect") == "Allow" and stmt.get("Action") == "*" and stmt.get("Resource") == "*":
                        findings.append(finding("IAM", uname, "Wildcard IAM allow policy", "High",
                            f"Inline policy '{pname}' grants Action '*' on Resource '*'.",
                            "Replace wildcard permissions with the minimum required actions and resources.", "IAM-001"))
                        break

        ec2 = session.client("ec2")
        reservations = ec2.describe_instances().get("Reservations", [])
        instances = [i for r in reservations for i in r.get("Instances", [])]
        resources["ec2_instances"] = len(instances)
        groups = ec2.describe_security_groups().get("SecurityGroups", [])
        resources["security_groups"] = len(groups)
        for group in groups:
            for perm in group.get("IpPermissions", []):
                proto = perm.get("IpProtocol")
                from_port, to_port = perm.get("FromPort"), perm.get("ToPort")
                ports = (proto == "-1" or (from_port is not None and to_port is not None and
                         from_port <= 22 <= to_port))
                open_world = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
                open_world6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                if ports and (open_world or open_world6):
                    findings.append(finding("Security Group", group["GroupId"], "SSH or all traffic exposed publicly",
                        "Critical", "An inbound rule exposes SSH or all protocols to the public internet.",
                        "Remove public ingress. Restrict source CIDRs to approved addresses and required ports.", "SG-001"))
                    break
        volumes = ec2.describe_volumes().get("Volumes", [])
        resources["ebs_volumes"] = len(volumes)
        for vol in volumes:
            if not vol.get("Encrypted", False):
                findings.append(finding("EBS", vol["VolumeId"], "EBS volume encryption disabled", "Medium",
                    "The EBS volume is not encrypted.",
                    "Use encrypted EBS volumes and enable encryption by default for the account/region.", "EBS-001"))

        rds = session.client("rds")
        dbs = rds.describe_db_instances().get("DBInstances", [])
        resources["rds_instances"] = len(dbs)
        for db in dbs:
            if db.get("PubliclyAccessible", False):
                findings.append(finding("RDS", db["DBInstanceIdentifier"], "RDS instance is publicly accessible",
                    "High", "The database instance has PubliclyAccessible enabled.",
                    "Disable public accessibility and access the database through private networking.", "RDS-001"))

        ct = session.client("cloudtrail")
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        resources["cloudtrail_trails"] = len(trails)
        if not trails:
            findings.append(finding("CloudTrail", "account", "No CloudTrail trail found", "High",
                "No CloudTrail trail was returned in the selected region/account context.",
                "Configure an organization or multi-region CloudTrail trail and protect its log destination.", "CT-001"))
        else:
            for trail in trails:
                if not trail.get("IsMultiRegionTrail", False):
                    findings.append(finding("CloudTrail", trail.get("Name", "unknown"),
                        "CloudTrail is not multi-region", "Medium",
                        "The trail is not configured as a multi-region trail.",
                        "Enable multi-region coverage and validate logging in all required regions.", "CT-002"))
        return findings, resources, account
    except NoCredentialsError:
        raise RuntimeError("AWS credentials not found. Configure an AWS profile or environment credentials.")
    except (ClientError, BotoCoreError) as exc:
        raise RuntimeError(f"AWS API error: {exc}")
