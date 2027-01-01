<div align="center">

# ◆ sclone

**Check the code before you let it in.**

A safer `git clone`, `git pull` and `bun install`. sclone scans the code for malware first, and asks you before anything risky gets through.

[![Tests](https://github.com/gmpaliwal07/sclone/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gmpaliwal07/sclone/actions/workflows/ci.yml)
[![Malware guard](https://github.com/gmpaliwal07/sclone/actions/workflows/guard.yml/badge.svg?branch=main)](https://github.com/gmpaliwal07/sclone/actions/workflows/guard.yml)
[![Release](https://img.shields.io/github/v/release/gmpaliwal07/sclone?color=blue)](https://github.com/gmpaliwal07/sclone/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made with Bun](https://img.shields.io/badge/made%20with-Bun-f9f1e1?logo=bun&logoColor=black)](https://bun.sh)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

![safe: git clone](https://img.shields.io/badge/safe-git%20clone-2ea44f)
![safe: git pull](https://img.shields.io/badge/safe-git%20pull-2ea44f)
![safe: branch switch](https://img.shields.io/badge/safe-branch%20switch-2ea44f)
![safe: bun install](https://img.shields.io/badge/safe-bun%20install-2ea44f)
![scans: pull requests](https://img.shields.io/badge/scans-pull%20requests-8250df)
![scans: all branches](https://img.shields.io/badge/scans-all%20branches-8250df)
![finds: hidden malware](https://img.shields.io/badge/finds-hidden%20malware-cf222e)
![finds: bad packages](https://img.shields.io/badge/finds-bad%20packages-cf222e)

<img src="assets/demo.svg" alt="sclone finds hidden code in postcss.config.mjs and asks before cloning" width="760">

</div>

Cloning a project feels harmless. But one hidden line in `postcss.config.mjs`, or a VS Code task that starts when you open the folder, can be enough to steal your passwords, tokens and crypto wallets.

**sclone checks first.** It downloads the code in a packed form that cannot run, scans it, and creates the files only if it looks clean or you say yes.

> [!CAUTION]
> **Already ran an infected project?** sclone keeps malware out, but it does not clean a computer. Stop using that computer, change your passwords and tokens from a different one, and use a clean-up tool such as [polinrider-scanner](https://github.com/meSingh/polinrider-scanner) if it was PolinRider.

## Quick start

**1. Download it for Linux.** On an ARM computer, replace `x64` with `arm64`.

```sh
curl -fLO https://github.com/gmpaliwal07/sclone/releases/latest/download/sclone-linux-x64.tar.gz
curl -fLO https://github.com/gmpaliwal07/sclone/releases/latest/download/SHA256SUMS
```

**2. Check the download, then install it.** The first line must say `OK`.

```sh
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf sclone-linux-x64.tar.gz sclone
install -Dm755 sclone ~/.local/bin/sclone
sclone --version
```

If `sclone` is not found, add `~/.local/bin` to your PATH.

You also need git. [Bun](https://bun.sh) is only needed for `sclone install` and `sclone add`. Alpine Linux is not supported, and macOS and Windows have not been tested.

<details>
<summary><b>Prove that GitHub built it from this code</b></summary>

With the [GitHub CLI](https://cli.github.com) signed in:

```sh
gh attestation verify sclone-linux-x64.tar.gz --repo gmpaliwal07/sclone
```

</details>

<details>
<summary><b>Build it yourself</b></summary>

You need Bun and git.

```sh
git clone https://github.com/gmpaliwal07/sclone
cd sclone
./install.sh      # builds sclone and copies it to ~/.local/bin
```

</details>

### First steps

**Try it without cloning anything.** This only scans, then deletes the download:

```sh
sclone scan https://github.com/owner/repo
```

**Then use it in place of `git clone`:**

```sh
sclone https://github.com/owner/repo
```

With the [GitHub CLI](https://cli.github.com) installed, sclone also shows the age and stars of a repository, and can find its open pull requests.

## Commands

| Instead of | Use | What it does |
|---|---|---|
| `git clone` | `sclone <url> [folder]` | Scan, then clone |
| `git pull` | `sclone pull` | Scan incoming changes, then merge |
| `git switch` | `sclone switch <branch>` | Scan a branch, then switch to it |
| `bun install` | `sclone install` | Scan packages, then install |
| `bun add` | `sclone add <package>` | Scan new packages, then add |

**Just want to look?** These never change your files:

| Command | Scans |
|---|---|
| `sclone scan <url>` | A repository |
| `sclone scan <url> --all-branches` | Every branch |
| `sclone scan <url> --pr 12` | One pull request, also from a fork |
| `sclone scan <url> --prs` | All open pull requests |
| `sclone scan ./folder` | A local folder |

Add `--all` to also show minor notes.

> [!IMPORTANT]
> The plain `git` and `bun` commands are not changed and **not protected**.

## Attacks it is built to catch

These tricks were all found in real infected projects:

| What you would see | What really happens |
|---|---|
| A normal `postcss.config.mjs` | Scrambled code sits far off-screen, after hundreds of spaces, and runs on every build |
| `"dev": "node init && next dev"` | A planted file named `init` runs before your app starts |
| A font named `fa-solid-400.woff2` | It is a script, and a hidden VS Code task runs it when you open the folder |
| A small Python helper, `session.py` | It fetches code stored on a blockchain and runs it |
| `AUTH_API_KEY` in a settings file | It is not a key. It hides the address the malware is downloaded from |

It also looks for:

- **Theft:** code that reads SSH keys, browser data or wallets and uses the network
- **Code that is decoded or downloaded, then run,** in JavaScript, Python, PHP, Ruby and shell scripts
- **Things that start by themselves:** install scripts, dev containers, git hooks, AI tool hooks
- **Bad packages:** known malware, lookalike names, unusual download sources
- **Disguised files:** programs named as images, links that leave the project

## How it works

1. **Download.** Repositories arrive as packed git data, and packages are scanned in memory. No project files are created yet.
2. **Scan.** Every file is read as text. Nothing from the project is run.
3. **Look up.** Package versions are checked against the [OSV](https://osv.dev) malware database.
4. **Decide.** If it looks clean, sclone continues. If not, it shows the file, the line and the reason, and asks you. Pressing Enter means No.
5. **Tidy up.** If you say No, the download is deleted. Nothing stays in your project or in Bun's cache.

## What the result means

| Result | What to do |
|---|---|
| **LOOKS CLEAN** | No known trick was found. Still be careful with people you do not know |
| **CHECK FIRST** | Unusual, but often harmless. Read the reason before you continue |
| **SUSPICIOUS** | Look at the file and line yourself. If you do not understand it, say No |
| **DANGEROUS** | This looks like malware. Say No and warn the owner |
| **NOT CHECKED** | That part could not be scanned. Do not treat it as clean |

## Why you can trust it

- **It never runs what it scans.** Code is only read.
- **You get exactly what was scanned:** the same commit, or the same package version and checksum.
- **It is honest about gaps.** If a check cannot finish, it says so and asks. In a script, where nobody can answer, it cancels.
- **Install scripts stay off** unless you pass `--allow-scripts`.
- **Your code stays with you.** It is never uploaded. See [Privacy](#privacy).
- **It has no package dependencies,** so there is less that can be hijacked.

Exit codes for scripts: `0` done, `1` cancelled or something found, `2` error.

<details>
<summary><b>Package lists it checks</b></summary>

Each exact version is looked up in the OSV malware database.

| Language | Files |
|---|---|
| JavaScript | `bun.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Python | `requirements.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` |
| PHP | `composer.lock` |
| Ruby | `Gemfile.lock` |
| Rust | `Cargo.lock` |
| Go | `go.sum` |
| Java, Kotlin | `pom.xml`, `gradle.lockfile` |
| .NET | `packages.lock.json` |
| Dart, Flutter | `pubspec.lock` |

</details>

## Limits

> [!WARNING]
> A clean result means no known trick was found. It does not prove that the code is safe. New or well-hidden malware can pass.

- `clone` scans only the commit it checks out. Use `sclone switch` to change branches, not `git switch`.
- Older commits are not scanned, so removed malware can still be in a repository's history.
- Submodules, Git LFS files and very large files are not scanned. sclone lists them.
- `sclone install` and `add` work with Bun only. For other languages, sclone checks the package list but does not download or scan the packages.
- Packages without an exact version, such as `flask>=3` in `requirements.txt`, cannot be looked up.
- Compiled programs cannot be inspected. In npm packages they are only a minor note.
- Code is not sandboxed when you run it later.

## Privacy

Names and versions of public packages are sent to OSV. Packages from private registries are not, where the lockfile shows the registry. Gradle and NuGet lockfiles do not, so all names in them are sent. Source code is never uploaded.

## Uninstall

Delete `~/.local/bin/sclone` and `~/.cache/sclone`.

## Security

Found a way around sclone? [Report it privately](SECURITY.md).

## License

[MIT](LICENSE)
