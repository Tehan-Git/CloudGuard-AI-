from scanner import demo_scan

def test_demo_scan_has_expected_findings():
    resources, findings, account = demo_scan()
    assert account == "DEMO-ACCOUNT"
    assert resources["s3_buckets"] >= 1
    assert len(findings) >= 1
    assert {f["severity"] for f in findings} <= {"Critical", "High", "Medium", "Low"}
