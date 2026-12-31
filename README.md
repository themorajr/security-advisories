<div align="center">

# 🛡️ Security Advisories

Vulnerability advisories and proofs of concept from my independent security research.

![Advisories](https://img.shields.io/badge/advisories-4-2f81f7?style=flat-square)
![Products](https://img.shields.io/badge/products-3-8957e5?style=flat-square)
[![License](https://img.shields.io/badge/license-MIT-3fb950?style=flat-square)](./LICENSE)

</div>

## Advisories

| Product | Advisory | Severity | CVE | Status |
|---|---|---|---|---|
| [**DinoPHP**](./dinophp) | [Authentication bypass via unsigned cookie](./dinophp/01-auth-helper-cookie-authentication-bypass.md) | 🔴 Critical 9.1 | Pending | ⚠️ Unpatched |
| [**DinoPHP**](./dinophp) | [Debug error page leaks `.env` secrets](./dinophp/02-unconditional-debug-error-page-leaks-env-secrets.md) | 🟠 High 7.5 | Pending | ⚠️ Unpatched |
| [**palworld-server-docker**](./palworld-server-docker) | [Shared CA private key allows TLS interception](./palworld-server-docker/01-baked-ca-private-key.md) | 🟡 Medium 6.5 | Pending ([GHSA](https://github.com/thijsvanloef/palworld-server-docker/security/advisories/GHSA-52g8-vc62-73rp)) | ✅ Fixed in 2.8.3 |
| [**Medal Desktop**](./Medal_desktop) | [Local API origin allowlist bypass](./Medal_desktop/medal-local-api-origin-bypass-report.md) | 🟡 Medium 4.3 | Pending | ✅ Fixed in 2652.761.1 |

<sub>Severity scores are CVSS 3.1.</sub>

---

<div align="center">

**Pakin Kornthamonphokin** · [@themorajr](https://github.com/themorajr)

</div>
