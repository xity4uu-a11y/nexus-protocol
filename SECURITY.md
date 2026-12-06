# Security Policy

## Open-Core Security Boundary
This repository publishes **only** the MIT-licensed client SDKs (TypeScript & Python), cryptographic voucher helpers, and client-side WebCrypto browser showcase.

To minimize attack surface, production clearinghouse routers, AegisGate enterprise policy servers, key management infrastructure, and operational deployment configs are maintained strictly in private environments and are intentionally excluded from this public repository.

## Public Showcase Hardening
All static pages under `docs/` enforce a strict Content Security Policy (`connect-src 'none'`) and operate 100% locally in the browser with zero external network calls, zero private keys, and zero hardcoded production treasury wallets.

## Reporting a Vulnerability
Please report security vulnerabilities responsibly via GitHub Security Advisories on this repository. Do not open public issues for unpatched cryptographic or spend-guardrail vulnerabilities.
