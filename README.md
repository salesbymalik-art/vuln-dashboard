# Automated Vulnerability Management Dashboard

A scheduled scanner for container images that finds CRITICAL/HIGH vulnerabilities using Trivy and sends automated alerts to Slack.

## What it does

- Scans a container image using **Trivy**
- Parses the scan output and filters only **CRITICAL** and **HIGH** severity vulnerabilities
- Sends a summary report to a **Slack channel** via webhook
- Runs automatically on a schedule using **cron**

## Tech Stack

- Python 3
- Trivy (vulnerability scanner)
- Slack Incoming Webhooks
- Cron (scheduling)

## Setup

1. Install Trivy: https://trivy.dev/latest/getting-started/installation/

2. Clone this repo:
```bash
git clone <your-repo-url>
cd vuln-dashboard
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

4. Set your Slack webhook URL as an environment variable:
```bash
export SLACK_WEBHOOK_URL="your_webhook_url_here"
```

5. Run the scanner:
```bash
python3 scanner.py
```

## Scheduling (optional)

To run the scan automatically every day at 9 AM, add this to your crontab (`crontab -e`):

```bash
0 9 * * * cd /path/to/vuln-dashboard && /usr/bin/python3 scanner.py >> scan_log.txt 2>&1
```

## Example Output

```
Total CRITICAL/HIGH found: 31
Slack response: 200
```

## Notes

- The webhook URL is never hardcoded — it's read from an environment variable for security.
- `scan_output.json` and `scan_log.txt` are generated at runtime and excluded from version control.
# vuln-dashboard
