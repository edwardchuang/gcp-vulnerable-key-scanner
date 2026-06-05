#!/bin/bash

REPORT_FILE="vulnerable_keys_report.csv"
ERROR_FILE="scan_errors.log"
TARGET_PROJECT=""

# Usage helper
show_help() {
  echo "GCP Vulnerable API Key Scanner"
  echo ""
  echo "Usage: $0 [options]"
  echo ""
  echo "Options:"
  echo "  -p, --project <project_id>  Scan a single specific GCP project"
  echo "  -o, --output <file_path>   Set custom output CSV file path (default: vulnerable_keys_report.csv)"
  echo "  -h, --help                 Show this help message"
  echo ""
}

# Parse options
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--project)
      TARGET_PROJECT="$2"
      shift 2
      ;;
    -o|--output)
      REPORT_FILE="$2"
      shift 2
      ;;
    -h|--help)
      show_help
      exit 0
      ;;
    *)
      echo "Unknown option: $1"
      show_help
      exit 1
      ;;
  esac
done

# Prerequisite Checks
echo "Checking prerequisites..."

if ! command -v gcloud &> /dev/null; then
  echo "Error: 'gcloud' CLI is not installed or not in PATH." >&2
  exit 1
fi

if ! command -v jq &> /dev/null; then
  echo "Error: 'jq' utility is not installed or not in PATH." >&2
  exit 1
fi

# Check gcloud authentication
ACTIVE_ACCOUNT=$(gcloud config get-value account 2>/dev/null)
if [[ -z "$ACTIVE_ACCOUNT" ]]; then
  echo "Error: No active gcloud account found. Please run 'gcloud auth login' first." >&2
  exit 1
fi
echo "Active gcloud account: $ACTIVE_ACCOUNT"

# Initialize report files
echo "Project,KeyName,KeyUID,VulnerabilityType,RemediationURL" > "$REPORT_FILE"
rm -f "$ERROR_FILE"

# Determine project scope
if [[ -n "$TARGET_PROJECT" ]]; then
  PROJECTS=("$TARGET_PROJECT")
else
  echo "Fetching accessible GCP projects list..."
  # Convert projects list output into an array safely (compatible with Bash v3/macOS default shell)
  PROJECTS=()
  while IFS= read -r line; do
    if [[ -n "$line" ]]; then
      PROJECTS+=("$line")
    fi
  done < <(gcloud projects list --format="value(projectId)" 2>/dev/null)
  if [[ ${#PROJECTS[@]} -eq 0 ]]; then
    echo "Error: No GCP projects found or failed to fetch projects list." >&2
    exit 1
  fi
fi

TOTAL_PROJECTS=${#PROJECTS[@]}
echo "Starting scan across $TOTAL_PROJECTS project(s)..."

for i in "${!PROJECTS[@]}"; do
  project="${PROJECTS[$i]}"
  echo "[ $((i+1)) / $TOTAL_PROJECTS ] Scanning Project: $project..."
  
  # Check if the API Keys API is enabled first or try listing keys.
  # Instead of swallowing stderr, we log it to scan_errors.log.
  KEYS_JSON_TEMP=$(mktemp)
  ERRORS_TEMP=$(mktemp)
  
  gcloud services api-keys list --project="$project" --format="json" > "$KEYS_JSON_TEMP" 2> "$ERRORS_TEMP"
  GCLOUD_STATUS=$?
  
  if [[ $GCLOUD_STATUS -ne 0 ]]; then
    ERROR_MSG=$(cat "$ERRORS_TEMP" | tr -d '\r\n')
    echo "  [FAIL] Failed to list keys in project '$project'. Error: $ERROR_MSG"
    echo "[Project: $project] $ERROR_MSG" >> "$ERROR_FILE"
    rm -f "$KEYS_JSON_TEMP" "$ERRORS_TEMP"
    continue
  fi
  
  # Ensure the JSON is not empty/null and parse vulnerabilities
  # We check if .state == "ACTIVE" to avoid raising flags on disabled keys.
  # We also construct direct console Remediation URLs.
  jq -r --arg proj "$project" '
    if . == null or length == 0 then
      empty
    else
      .[] | 
      select(.state == "ACTIVE" or .state == null) |
      if .restrictions == null or .restrictions == {} then
        [$proj, .displayName, .uid, "CRITICAL: Totally Unrestricted", "https://console.cloud.google.com/apis/credentials/key/" + .uid + "?project=" + $proj] | @csv
      elif (.restrictions.apiTargets | length) == 0 or .restrictions.apiTargets == null then
        [$proj, .displayName, .uid, "HIGH: Missing API Restrictions", "https://console.cloud.google.com/apis/credentials/key/" + .uid + "?project=" + $proj] | @csv
      elif (.restrictions.browserKeyRestrictions == null and .restrictions.serverKeyRestrictions == null and .restrictions.androidKeyRestrictions == null and .restrictions.iosKeyRestrictions == null) then
        [$proj, .displayName, .uid, "MEDIUM: Missing App Restrictions", "https://console.cloud.google.com/apis/credentials/key/" + .uid + "?project=" + $proj] | @csv
      else
        empty
      end
    end
  ' "$KEYS_JSON_TEMP" >> "$REPORT_FILE" 2>> "$ERROR_FILE"
  
  rm -f "$KEYS_JSON_TEMP" "$ERRORS_TEMP"
done

echo ""
echo "=========================================="
echo "Scan complete!"
echo "Results saved to: $REPORT_FILE"
if [[ -f "$ERROR_FILE" && -s "$ERROR_FILE" ]]; then
  echo "Some errors or warnings were logged to: $ERROR_FILE"
fi
echo "=========================================="
