# Security Policy

## Scope & Ethical Use

`ctfkit` is developed strictly for **Capture The Flag (CTF) competitions, digital forensics, defensive security auditing, and passive public-source OSINT**.

- Do **not** use `ctfkit` against targets without proper authorization.
- `ctfkit` intentionally avoids active exploitation, login/CAPTCHA bypasses, credential brute-forcing, or harvesting private personal data (PII).

## Reporting a Vulnerability in `ctfkit`

If you discover a security vulnerability in `ctfkit` itself (for example, command injection in CLI wrappers, path traversal during file carving/repair, or unsafe parsing of untrusted CTF media):

1. **Do not** open a public issue with exploit details before a fix is available.
2. Report privately via GitHub Security Advisories on [Artemisee77/ctfkit](https://github.com/Artemisee77/ctfkit/security/advisories) or contact the repository maintainer directly.
3. Include a minimal reproduction sample and expected vs actual behavior so we can patch and add regression tests promptly.
