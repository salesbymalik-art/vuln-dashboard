import os
import subprocess
import json
import logging
import sys

import requests

# ---------- Logging setup ----------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("scan_log.txt"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger(__name__)


def scan_image(image_name):
    """Run Trivy scan. Returns raw JSON string, or None on failure."""
    logger.info(f"Starting Trivy scan for image: {image_name}")
    try:
        result = subprocess.run(
            ["trivy", "image", "-f", "json", image_name],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except FileNotFoundError:
        logger.error("Trivy binary not found. Is Trivy installed and in PATH?")
        return None
    except subprocess.TimeoutExpired:
        logger.error("Trivy scan timed out after 300 seconds.")
        return None

    if result.returncode != 0:
        logger.error(f"Trivy scan failed (exit code {result.returncode}): {result.stderr.strip()}")
        return None

    return result.stdout


def parse_critical_high(raw_output):
    """Parse raw Trivy JSON string into a list of CRITICAL/HIGH findings. Returns [] on bad input."""
    if not raw_output:
        logger.warning("No scan output to parse.")
        return []

    try:
        data = json.loads(raw_output)
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse Trivy JSON output: {e}")
        return []

    findings = []
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            if vuln.get("Severity") in ("CRITICAL", "HIGH"):
                findings.append({
                    "id": vuln.get("VulnerabilityID"),
                    "pkg": vuln.get("PkgName"),
                    "severity": vuln.get("Severity"),
                })
    return findings


def send_to_slack(findings):
    """Send findings summary to Slack. Returns True on success, False otherwise."""
    webhook_url = os.environ.get("SLACK_WEBHOOK_URL")
    if not webhook_url:
        logger.error("SLACK_WEBHOOK_URL environment variable not set. Skipping Slack alert.")
        return False

    if not findings:
        message = "✅ No CRITICAL/HIGH vulnerabilities found."
    else:
        lines = [f"🚨 {len(findings)} CRITICAL/HIGH vulnerabilities found:\n"]
        for f in findings[:10]:
            lines.append(f"• {f['id']} — {f['pkg']} ({f['severity']})")
        message = "\n".join(lines)

    payload = {"text": message}

    try:
        response = requests.post(webhook_url, json=payload, timeout=10)
    except requests.exceptions.ConnectionError:
        logger.error("Could not connect to Slack (network/DNS issue).")
        return False
    except requests.exceptions.Timeout:
        logger.error("Slack request timed out.")
        return False
    except requests.exceptions.RequestException as e:
        logger.error(f"Slack request failed: {e}")
        return False

    if response.status_code != 200:
        logger.error(f"Slack responded with non-200 status: {response.status_code} — {response.text}")
        return False

    logger.info(f"Slack response: {response.status_code}")
    return True


if __name__ == "__main__":
    output = scan_image("nginx:latest")
    if output is None:
        logger.error("Scan failed. Exiting.")
        sys.exit(1)

    findings = parse_critical_high(output)
    logger.info(f"Total CRITICAL/HIGH found: {len(findings)}")

    if not send_to_slack(findings):
        logger.error("Failed to deliver Slack alert.")
        sys.exit(1)