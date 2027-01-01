# sclone

Scans code **before** it reaches your system, and asks before continuing if something looks dangerous.

```sh
sclone https://github.com/owner/repo     # scan, then clone
sclone pull                              # scan incoming changes, then merge
sclone install                           # scan packages, then bun install
sclone add zod                           # scan new packages, then bun add
sclone scan https://github.com/owner/repo  # scan only, clone nothing
sclone scan <url> --all-branches         # every branch
sclone scan <url> --pr 12                # one pull request, also from a fork
sclone scan <url> --prs                  # all open pull requests (needs gh)
sclone switch <branch>                   # scan a branch, then switch to it
sclone scan ./folder                     # scan a local folder; --all shows minor notes
```

Example: a repository with a payload planted in its build config.

```
  ◆ sclone  github.com/example/shop

  ✓ Downloaded  packed data only, no files created
  ✓ Scanned 297 files  commit 1a2b3c4d5e

   CRITICAL  postcss.config.mjs:9
    • Scrambled code is hidden off-screen, a common way to plant malware
    • This config file has a 33124-character line, which can hide code

   HIGH  package.json:6
    • Script "dev" first runs the file "init": node init && next dev

  ✗ DANGEROUS  Looks like malware. Do not run this code.  1 critical · 2 high

  Clone anyway?  y = yes   N = no   v = view everything  ›
```

Plain `git clone`, `git pull`, `git switch` and `bun install` are not changed and **not protected**.

## Install

Needs `bun` and `git`. `gh` is optional and adds repository details.

```sh
git clone https://github.com/gmpaliwal07/sclone
cd sclone
./install.sh      # builds and copies to ~/.local/bin/sclone
```

Run it again after changing the source. To uninstall, delete `~/.local/bin/sclone` and `~/.cache/sclone`.

## How it works

- **clone** downloads only git's database, reads the files from there, and creates them on disk after the scan. Choosing No deletes the download.
- **scan \<url>** does the same in the system's temporary folder (kept in memory on many Linux systems) and always deletes it. Downloads left by a crash are removed the next time sclone uses that folder.
- **pull** downloads into a temporary repository outside your project, scans every changed file, and copies in exactly the commit it scanned. Choosing No leaves nothing in your `.git` folder. Only the branch you are on is updated, not other branches or tags.
- **scan --all-branches, --pr, --prs** check the newest commit of each branch or pull request. Problems that are not on the default branch are marked as new. Anything that could not be checked is listed and never counts as clean.
- **switch** scans what would change in your files. A branch you do not have yet is first downloaded outside your project.
- **install / add** work out versions in a temporary folder, look packages up in the [OSV](https://osv.dev) malware database, verify checksums, and scan each package. Bun then installs exactly those versions. Until you accept, nothing is written to your project or to Bun's cache.
- Install scripts are skipped unless you pass `--allow-scripts`.
- Packages you have already checked or accepted are remembered by checksum in `~/.cache/sclone`.

It looks for obfuscated code, code that is decoded or downloaded and then run, access to keys and wallets, payloads in config files such as `postcss.config.mjs`, commands that run automatically (install scripts, VS Code tasks, AI tool hooks), disguised files, and suspicious dependencies.

If a check cannot be completed, for example because OSV is offline, sclone asks. When nobody can answer, such as in a script, it cancels.

Exit codes: `0` done, `1` cancelled or suspicious content found, `2` error.

## Package lists it checks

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

## Limits

- **A clean result does not prove that code is safe.** New or well-hidden malware can pass.
- `clone` scans only the commit it checks out. Use `sclone switch` to change branches, not `git switch`.
- Older commits are not scanned, so removed malware can still be in a repository's history.
- Submodules, Git LFS files and very large files are not scanned. sclone lists them.
- `sclone install` and `add` work with Bun only. For other languages, sclone checks the package list but does not download or scan the packages.
- Packages without an exact version, such as `flask>=3` in `requirements.txt`, cannot be looked up.
- Compiled programs cannot be inspected. In npm packages they are only a minor note.
- Code is not sandboxed when you run it later.

## Privacy

Names and versions of public npm packages are sent to OSV. Packages from private registries are not, where the lockfile shows the registry. Gradle and NuGet lockfiles do not, so all names in them are sent. Source code is never uploaded.

## Development

`bun test` runs the tests. The test files contain harmless imitations of malware, and one rule file contains the patterns it searches for, so scanning this repository with sclone reports both. Rules are in `src/scan/rules/`. Increase `RULES_VERSION` in `src/scan/engine.ts` when changing them, so remembered packages are scanned again.

## License

MIT
