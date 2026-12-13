# Security policy

## Supported versions

Only the `main` branch is maintained. Fixes are not backported.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **GitHub:** use [private vulnerability reporting](https://github.com/aitanibadova-commits/integrity-guard/security/advisories/new)
  (Security tab → "Report a vulnerability"), or
- **Email:** aitanibadova@gmail.com with "security: integrity-guard" in the subject.

Include the version or commit, the steps or input that trigger the problem, and what you expected
instead. For crashes on crafted input, attach the smallest input you have, or a script that
generates it.

I will acknowledge the report, keep you updated while I work on a fix, and credit you in the
release notes unless you prefer otherwise. Please give me a reasonable time to release a fix
before disclosing details publicly.

## Scope

In scope for **integrity-guard**: ways to modify monitored files without detection, tamper with the baseline, or crash the checker with crafted files.

Out of scope: problems that need an already-compromised machine or account, and findings from
automated scanners without a demonstrated impact.
