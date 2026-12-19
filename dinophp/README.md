# DinoPHP Security Advisories

Security advisories for [DinoPHP/DinoPHP](https://github.com/DinoPHP/DinoPHP) (`dinophp/dinophp`, latest release `1.0.2`, commit `6108e27`).

> **Repository Status:** The upstream repository was archived by its owner as read-only on **2026-12-15** without releasing patches. All findings listed below remain **unpatched**.

## Advisories

| # | Title | Affected Versions | Component | CWE | CVSS 3.1 | CVE | Status |
|---|---|---|---|---|---|---|---|
| 01 | [Authentication Bypass via Unsigned Cookie in `auth()`](./01-auth-helper-cookie-authentication-bypass.md) | `1.0.1`, `1.0.2` | `src/Helpers/helper.php` (`auth()`) | CWE-565 | 9.1 (Critical) | Pending | Unpatched |
| 02 | [Unconditional Debug Error Page Leaks `.env` Secrets](./02-unconditional-debug-error-page-leaks-env-secrets.md) | `1.0.2` (`.env` leak); `1.0.1` (debug page only) | `src/Exception/Whoops.php` (`Whoops::handle()`) | CWE-209 / CWE-489 | 7.5 (High) | Pending | Unpatched |

## Coordination Summary

- **2026-12-08 21:27 UTC (`2026-12-09 04:27 ICT`):** Reported advisory `01` to the maintainer via email and contacted the maintainer on the repository the same day.
- **2026-12-15 08:30 UTC (`2026-12-15 15:30 ICT`):** Sent a final follow-up noting a planned disclosure date of `2026-12-24 02:00 UTC` (`09:00 ICT`).
- **2026-12-15:** Upstream repository archived as read-only with no reply or fix. Advisory `02` was not separately emailed due to the archive.
- **2026-12-20:** Published advisories `01` and `02` ahead of the original schedule since no patch will be issued.

## Reporter

Pakin Kornthamonphokin