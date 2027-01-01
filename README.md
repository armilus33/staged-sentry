# Staged Sentry

[![Verify](https://github.com/armilus33/staged-sentry/actions/workflows/verify.yml/badge.svg)](https://github.com/armilus33/staged-sentry/actions/workflows/verify.yml)

Screen the full Git index before a commit. A report contains rule names and one-based entry positions instead of file contents or paths. Runs offline with Node.js 22+ and Git. No packages, API keys or listening ports required.

## Get started

Review the source and hook before enabling them. In this repository, configure your own GitHub noreply identity locally and run the following commands.

~~~sh
node --test
# On Linux and macOS, grant execute permission to the reviewed hook.
chmod +x .githooks/pre-commit
git config --local core.hooksPath .githooks
git hook run pre-commit
node guard.mjs check
node guard.mjs audit ..
~~~

In Windows PowerShell, skip the chmod command. Stop if the hook check is skipped, reports a warning or fails. Setting core.hooksPath replaces the active hook directory for this project. Check for existing hooks first.

In another reviewed project, run the CLI by absolute path and supply the repository directory after check. Run audit from a clean shell on a directory of trusted local repositories. Avoid inherited Git environment overrides. Only ordinary direct child repositories with a .git directory are included.

## Local API

Import check(directory), audit(parent) or inspect(filename, buffer) from guard.mjs. The CLI also returns JSON. Exit 0 means screening passed, 1 means review needed or no repos found, and 2 indicates invocation or directory errors. Locate a reported entry locally using the order of git ls-files --stage. Never paste sensitive findings into tickets.

The audit target is a planning metric. A screened repository does not count as a published update.

## Limits

This heuristic flags common credentials, private paths, email addresses, restricted filenames, binary data and non-noreply Git identities. It can miss secrets and can flag safe examples. It holds unsupported entries, unmerged files, files above 2 MiB and snapshots above 24 MiB for review. It does not inspect history, untracked files, commit messages, dependencies or the running application. Hooks are local and bypassable. Run independent secret scanning, dependency checks, tests and manual review before publication.
