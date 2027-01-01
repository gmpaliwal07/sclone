<div align="center">

# ◆ sclone

**Safe `git clone`: scans code for malware before it reaches your computer.**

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

Malware now hides in ordinary repositories: in a build config, an install script, or an editor task that runs when you open the folder. By the time you look, it has already run.

`sclone` replaces the commands that bring code in. It downloads the code in a form that cannot run, scans it, and continues only if it looks clean or you agree.

## Quick start

You need [Bun](https://bun.sh) and git. The [GitHub CLI](https://cli.github.com) is optional and adds repository details and `--prs`.

```sh
git clone https://github.com/gmpaliwal07/sclone
cd sclone
./install.sh      # builds and copies to ~/.local/bin/sclone
```

```sh
sclone https://github.com/owner/repo
```

## Commands

| Instead of | Use | What it does |
|---|---|---|
| `git clone` | `sclone <url> [folder]` | Scan, then clone |
| `git pull` | `sclone pull` | Scan incoming changes, then merge |
| `git switch` | `sclone switch <branch>` | Scan a branch, then switch to it |
| `bun install` | `sclone install` | Scan packages, then install |
| `bun add` | `sclone add <package>` | Scan new packages, then add |

**Only look, change nothing:**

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

## What it finds

- **Hidden code:** scrambled JavaScript, invisible characters, code pushed off-screen by spaces
- **Code that is decoded or downloaded, then run,** in JavaScript, Python, PHP, Ruby and shell scripts
- **Build configs that do too much,** such as `postcss.config.mjs`, `next.config.js` or `vite.config.ts`
- **Things that run by themselves:** install scripts, VS Code tasks, dev containers, git hooks, AI tool hooks
- **Theft:** code that reads SSH keys, browser data or wallets and uses the network
- **Disguised files:** a script named `.woff2`, a program named `.png`, links that leave the project
- **Bad packages:** known malware, lookalike names, unusual download sources

## How it works

1. **Download safely.** Repositories arrive as packed git data and packages in memory. No project files are created.
2. **Scan.** Files are read as text. Nothing from the repository or package is run.
3. **Look up packages** in the [OSV](https://osv.dev) malware database.
4. **Decide.** If it looks clean, continue. If not, show the file, line and reason, and ask. Enter means No.
5. **Clean up.** After No, the download is deleted. Nothing is left in your project or in Bun's cache.

Exactly the commit or package version that was scanned is the one you get. Install scripts are skipped unless you pass `--allow-scripts`. If a check cannot finish, sclone says so and asks. In a script, where nobody can answer, it cancels.

Exit codes: `0` done, `1` cancelled or something found, `2` error.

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
> A clean result does not prove that code is safe. New or well-hidden malware can pass.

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
