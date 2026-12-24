# Medal Desktop Security Advisories

Security advisory for the [Medal](https://medal.tv) Desktop Client for Windows (x64).

> **Status:** Fixed in **2652.761.1**. Users should update to this version or later.

## Advisories

| # | Title | Confirmed Affected | Fixed | Component | CWE | CVSS 3.1 | CVE | Status |
|---|---|---|---|---|---|---|---|---|
| 01 | [Origin Allowlist Bypass in Local Plugin API Exposes API Token and Local Clip Data](./medal-local-api-origin-bypass-report.md) | `2651.753.1` | `2652.761.1` | Local plugin HTTP API (`127.0.0.1:26905`) | CWE-942 | 4.3 (Medium) | Pending | Fixed |

Earlier versions were not tested.

## Summary

The local plugin API is meant for FiveM in-game pages, whose origins look like `https://cfx-nui-<resource>`. Its `Origin` check also accepts dots, so a public domain whose hostname starts with `cfx-nui-` passes. If a logged-in user opens a page on such a domain and allows any browser prompt for local network access, the page can obtain the API token and read recent clip metadata, local file paths and clip thumbnails.

Screenshots are in [`evidence/`](./evidence).

## Coordination Summary

- **2026-12-17:** Reported to the vendor.
- **2026-12-18:** Vendor acknowledged the report and forwarded it for a fix.
- **2026-12-21:** Vendor asked for disclosure to be held until the fix was live. The reporter agreed.
- **2026-12-23:** Fix confirmed as publicly released. Version `2652.761.1` rejects the PoC origin.

## Reporter

Pakin Kornthamonphokin
