# CloudGuard AI
Automated AWS cloud security misconfiguration detection and risk assessment — internship project MVP.

## Features
- Demo mode (no AWS credentials needed)
- Read-only AWS scanning through Boto3
- Checks for S3 public-access protections / public bucket policy, selected IAM wildcard inline policies, public SSH or all-protocol security-group ingress, unencrypted EBS volumes, publicly accessible RDS instances, and CloudTrail presence / multi-region setting
- Risk severity labels and remediation guidance
- Flask web dashboard, SQLite scan history, PDF reports

## 1. Requirements
- Python 3.10 or newer
- pip
- For live scans: an AWS account and AWS CLI credentials configured locally

## 2. Install
### Windows PowerShell
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python app.py
```
Open http://127.0.0.1:5000

## 3. Try demo mode
Choose **New scan → Demo mode → Run scan**. Demo mode uses fictional sample data and does not connect to AWS.

## 4. Configure live AWS scanning
1. Install and configure AWS CLI (`aws configure`) or use a named AWS profile.
2. Set `AWS_DEFAULT_REGION` in `.env`.
3. Ensure the identity has only the read permissions required by the scanner.
4. Open New scan, select Live AWS scan, and run.

The scanner calls APIs such as STS GetCallerIdentity, S3 ListAllMyBuckets / GetPublicAccessBlock / GetBucketPolicyStatus, IAM ListUsers / ListUserPolicies / GetUserPolicy, EC2 DescribeInstances / DescribeSecurityGroups / DescribeVolumes, RDS DescribeDBInstances, and CloudTrail DescribeTrails. AWS permissions and API availability vary. Access-denied responses for individual S3 bucket checks are conservatively flagged for review; other API errors may stop the scan.

### Example least-privilege policy starting point
This policy is a teaching template, not a guaranteed complete policy for every account. Review it against the actual API calls and your organization's rules before use. Attach it to a dedicated assessment role, not a personal administrator identity.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":["sts:GetCallerIdentity"],"Resource":"*"},
    {"Effect":"Allow","Action":["s3:ListAllMyBuckets","s3:GetBucketPublicAccessBlock","s3:GetBucketPolicyStatus"],"Resource":"*"},
    {"Effect":"Allow","Action":["iam:ListUsers","iam:ListUserPolicies","iam:GetUserPolicy"],"Resource":"*"},
    {"Effect":"Allow","Action":["ec2:DescribeInstances","ec2:DescribeSecurityGroups","ec2:DescribeVolumes"],"Resource":"*"},
    {"Effect":"Allow","Action":["rds:DescribeDBInstances"],"Resource":"*"},
    {"Effect":"Allow","Action":["cloudtrail:DescribeTrails"],"Resource":"*"}
  ]
}
```

## 5. Run tests
```bash
pytest -q
```

## 6. Important limitations
This is an educational MVP, not a complete CSPM product, penetration-testing tool, or compliance certification. It does not inspect every IAM policy attachment, every S3 access path, all network paths, all regions, or all AWS services. In particular:
- IAM check currently inspects inline user policies only; it does not fully analyze group/role/managed policies or policy conditions.
- Security group check is a targeted rule heuristic, not full reachability analysis.
- CloudTrail check reports trail metadata but does not validate delivery, log integrity, organization-wide coverage, or event selectors.
- S3 access can also be granted through access points, ACLs, policies, and cross-account grants; review findings manually.
- RDS check only tests `PubliclyAccessible`; network reachability also depends on VPC and security-group rules.
- Some checks require permissions not present in the sample IAM policy depending on account configuration.
- No automated remediation is performed.

## 7. Suggested internship extensions
1. Add AWS Config and Security Hub integration.
2. Add full IAM policy evaluation using AWS IAM Access Analyzer / policy simulator.
3. Add organization-wide multi-account and multi-region scanning.
4. Add CIS AWS Foundations Benchmark mapping with documented control coverage.
5. Add trend charts and scan-to-scan comparison.
6. Add role-based login, audit logs, and secure deployment.
7. Add explainable ML risk prioritization only after collecting and validating labelled findings.

## 8. Project title
**Intelligent Cloud Security Misconfiguration Detection and Risk Assessment System for AWS (CloudGuard AI)**

## 9. Suggested academic evaluation
Evaluate detection precision and recall against a controlled set of deliberately misconfigured test resources. Report false positives, false negatives, scan duration, resource coverage, and remediation validation. Never create public resources or weaken a production account for testing.
