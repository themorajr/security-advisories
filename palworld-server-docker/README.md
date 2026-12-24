# palworld-server-docker Security Advisories

Security advisory for [thijsvanloef/palworld-server-docker](https://github.com/thijsvanloef/palworld-server-docker), a Docker image for running a Palworld dedicated server.

> **Status:** Fixed in **2.8.3**. Users should update to this version or later and recreate their containers.

## Advisories

| # | Title | Affected Versions | Fixed | Component | CWE | CVSS 3.1 | GHSA | CVE | Status |
|---|---|---|---|---|---|---|---|---|---|
| 01 | [Shared CA Private Key Shipped in the Public Image Allows TLS Interception](./01-baked-ca-private-key.md) | `>= 1.4.0, <= 2.8.2` | `2.8.3` | `Dockerfile` (community proxy CA) | CWE-321 / CWE-295 | 6.5 (Medium) | [GHSA-52g8-vc62-73rp](https://github.com/thijsvanloef/palworld-server-docker/security/advisories/GHSA-52g8-vc62-73rp) | Pending | Fixed |

## Summary

The image build generated a certificate authority, left its private key in the published image and added the certificate to the container's system trust store. Anyone could read the key with `docker pull`. An attacker on the container's network path could then forge a certificate for any hostname and intercept or alter its outbound HTTPS traffic, including Discord webhook tokens.

## Coordination Summary

- **2026-12-07:** Reported to the maintainer through a private GitHub security advisory.
- **2026-12-14:** Confirmed that release 2.8.2 was still affected and updated the version range.
- **2026-12-19:** Maintainer released 2.8.3 with the fix.
- **2026-12-23:** Maintainer accepted the report, requested a CVE and published the advisory.

## Reporter

Pakin Kornthamonphokin
