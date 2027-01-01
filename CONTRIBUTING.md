# Contributing

You need [Bun](https://bun.sh) and git. There are no packages to install.

```sh
bun test         # run the tests
./install.sh     # build and install your version
```

## Changing a rule

Rules are in `src/scan/rules/`, one file per group.

1. Add a test that catches the attack, and one that stays quiet on ordinary code.
2. Increase `RULES_VERSION` in `src/scan/engine.ts`, so that remembered packages are scanned again.
3. Scan a few popular repositories to look for false alarms.

Files being scanned are hostile, so patterns must run in roughly linear time. Use bounded repeats such as `{0,5}`.

## Test samples

Never add working malware or real addresses. Write a harmless imitation, and break it up with `¦`, for example `ev¦al(`. The test helpers remove the marker. Without it, the malware scan on your pull request fails.

