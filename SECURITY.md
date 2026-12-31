# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue for a suspected vulnerability.

Include the version or commit you tested, what you did, and what happened.

## Scope

In scope are flaws in prompt-fuzz itself, for example:

- an API key or other credential being written to a report, a log, or disk
- a crafted model response or report file that makes prompt-fuzz run code, write outside the paths it was given, or misreport a violation as clean
- a compromised dependency or build step

Out of scope: jailbreaks of third-party models that you found by running prompt-fuzz. Report those to the model's provider.

## Supported versions

Fixes land on `master`. There are no maintained release branches.
