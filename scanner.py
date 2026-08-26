import os
import subprocess
import json
import requests


def scan_image(image_name):
    result = subprocess.run(
        ["trivy", "image", "-f", "json", image_name],
        capture_output=True,
        text=True
    )
    return result.stdout


def parse_critical_high(raw_output):
    data = json.loads(raw_output)
    findings = []

    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            if vuln.get("Severity") in ("CRITICAL", "HIGH"):
                findings.append({
                    "id": vuln.get("VulnerabilityID"),
                    "pkg": vuln.get("PkgName"),
                    "severity": vuln.get("Severity"),
                })
    return findings


def send_to_slack(findings):
    webhook_url = os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook_url:
        print("Webhook URL not set!")
        return

    if not findings:
        message = "✅ No CRITICAL/HIGH vulnerabilities found."
    else:
        lines = [f"🚨 {len(findings)} CRITICAL/HIGH vulnerabilities found:\n"]
        for f in findings[:10]:
            lines.append(f"• {f['id']} — {f['pkg']} ({f['severity']})")
        message = "\n".join(lines)

    payload = {"text": message}
    response = requests.post(webhook_url, json=payload)
    print(f"Slack response: {response.status_code}")


if __name__ == "__main__":
    output = scan_image("nginx:latest")
    findings = parse_critical_high(output)
    print(f"Total CRITICAL/HIGH found: {len(findings)}")
    send_to_slack(findings)