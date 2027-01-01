# Security

## Report a problem privately

Use [Report a vulnerability](https://github.com/gmpaliwal07/sclone/security/advisories/new). Please do not open a public issue.

Most important are ways to:

- run code from a repository or package while sclone is scanning it
- get files onto the disk, or commits into a project, without the scan or after answering No
- make sclone report "looks clean" for something it did not check
- send private package names or source code to an outside service

Malware that the rules do not recognise is not a vulnerability. Please open a "Missed malware" issue for it, without working malware.

## Supported version

Only the newest version on `main` receives fixes.

## How this repository is protected

- `main` changes only through pull requests, for everyone, including the owner.
- Tests and a malware scan must pass before merging. The scan uses sclone built from `main`, never from the pull request.
- Every branch and open pull request is scanned every six hours. Findings open an issue that notifies the owner.
- GitHub Actions are pinned to exact commits, and sclone has no package dependencies.
