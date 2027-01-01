#!/usr/bin/env bash
# Used by .github/workflows/guard.yml. Scans this repository on GitHub and opens an issue if something is found.
set -uo pipefail

url="https://github.com/${GITHUB_REPOSITORY}"
owner="${GITHUB_REPOSITORY_OWNER}"
label="malware-alert"
output="$(mktemp)"

if [[ "${PR_NUMBER:-}" =~ ^[0-9]+$ ]]; then
  subject="pull request #${PR_NUMBER}"
  NO_COLOR=1 "$HOME/.local/bin/sclone" scan "$url" --pr "$PR_NUMBER" >"$output" 2>&1
else
  subject="branches"
  NO_COLOR=1 "$HOME/.local/bin/sclone" scan "$url" --all-branches >"$output" 2>&1
fi
code=$?

cat "$output"
if [[ $code -eq 0 ]]; then
  exit 0
fi

# The report quotes untrusted text. Without backticks and @ it cannot leave the code block or notify other people.
report="$(tr -d '`@' <"$output" | head -c 50000)"
title="Malware alert: ${subject}"
if [[ $code -eq 1 ]]; then
  lead="sclone found something suspicious, or could not check everything, in ${subject}."
else
  lead="sclone could not finish scanning ${subject}, so it has not been checked."
fi
body="@${owner} ${lead}

**Do not merge, check out or run it until you have read the report.**

\`\`\`text
${report}
\`\`\`

[Workflow run](${url}/actions/runs/${GITHUB_RUN_ID})"

gh label create "$label" --repo "$GITHUB_REPOSITORY" --color B60205 --description "Opened by the malware guard" 2>/dev/null
existing="$(gh issue list --repo "$GITHUB_REPOSITORY" --state open --label "$label" --limit 100 --json number,title --jq ".[] | select(.title == \"${title}\") | .number" | head -n 1)"
if [[ -n "$existing" ]]; then
  gh issue comment "$existing" --repo "$GITHUB_REPOSITORY" --body "$body"
else
  gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --label "$label" --assignee "$owner" --body "$body"
fi
exit 1
