---
name: gcp-vulnerable-key-scanner
description: Audits multiple Google Cloud Platform (GCP) projects to identify misconfigured, unrestricted, or vulnerable API keys. Use this skill when an administrator needs to scan the organization for API key security risks or AI abuse vectors.
---

# GCP Vulnerable API Key Scanner

**Goal:** Proactively scan GCP projects to find active API keys that lack necessary API or application restrictions, presenting the findings in a clean, actionable audit report.

## Instructions

1. **Determine Scope:** Identify if the user wants to scan all accessible projects or target a specific GCP project.
2. **Execute the Scan:** Run the included `scripts/scan.sh` script.
   * Command to scan all accessible projects:
     ```bash
     bash scripts/scan.sh
     ```
   * Command to target a specific project:
     ```bash
     bash scripts/scan.sh -p <PROJECT_ID>
     ```
3. **Format the Output:**
   * The script will generate a `vulnerable_keys_report.csv` file.
   * Read this file and present it to the user as a clean Markdown table, making sure to include the direct `RemediationURL` as clickable links for easy administrative action.
   * Check if any errors occurred during the scan by checking for a non-empty `scan_errors.log` file, and report any skipped projects or issues to the user.

## Risk Categories

* **CRITICAL:** Active keys with no restrictions. Anyone can use them for any API.
* **HIGH:** Active keys missing API target restrictions. These are high-risk for AI/API abuse (e.g., old Maps/Firebase keys silently gaining access to newly enabled Agent Platform/Gemini APIs).
* **MEDIUM:** Active keys missing application restrictions (IPs/Referrers). They are restricted to specific APIs but can be called from anywhere.

## Constraints

* Do NOT attempt to automatically delete, rotate, or modify the API keys. 
* Do NOT output raw JSON to the user. Always parse the CSV into a readable table.
