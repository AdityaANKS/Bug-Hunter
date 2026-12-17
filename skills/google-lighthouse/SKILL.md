---
name: google-lighthouse
description: Automated web page quality, client-side security, and frontend performance auditing using Google Lighthouse. Detects vulnerable JavaScript libraries (CVEs), Content Security Policy (CSP) validation, HTTPS/HSTS transport security, mixed content, and Core Web Vitals.
---

# Google Lighthouse Security & Web Audit

Google Lighthouse is an open-source, automated tool for improving the quality of web applications. In security assessments and penetration testing, Lighthouse provides critical automated insights into client-side security posture, outdated front-end components, Content Security Policy weaknesses, and performance bottlenecks.

## Security Audit Capabilities

### 1. Vulnerable JavaScript Libraries (`no-vulnerable-libraries`)
- Scans client-side scripts, frameworks (jQuery, React, Vue, Angular, Lodash, Bootstrap), and CDN assets.
- Maps detected library versions to public CVE vulnerability databases.
- Identifies known XSS, Prototype Pollution, and Remote Code Execution flaws in frontend dependencies.

### 2. Content Security Policy (CSP) Validation (`csp-xss`)
- Evaluates CSP headers for missing or ineffective anti-XSS policies.
- Flags unsafe directives such as `unsafe-inline`, `unsafe-eval`, or overly broad wildcards (`*`, `data:`).
- Verifies script nonce/hash enforcement.

### 3. Transport Security & Mixed Content (`is-on-https`, `redirects-http`)
- Ensures all traffic is enforced over HTTPS with valid SSL/TLS certificates.
- Identifies passive and active mixed content (HTTP resources loaded on HTTPS pages).
- Validates HTTP to HTTPS 301/308 redirects.

### 4. Form & Authentication Security (`password-inputs-can-be-pasted`)
- Audits password input fields and form actions.
- Detects non-HTTPS form submission actions.
- Flags user-interface restrictions that degrade password manager security.

---

## Usage in Bug Hunter

### Built-in Agent Tool
The agent can invoke Google Lighthouse directly using the `lighthouse_audit` tool:
```json
{
  "name": "lighthouse_audit",
  "arguments": {
    "url": "https://target.com",
    "preset": "desktop",
    "categories": ["best-practices", "seo", "performance"]
  }
}
```

### CLI Command
Run Lighthouse directly from the Bug Hunter CLI:
```bash
# Standard desktop audit
bughunter lighthouse https://example.com

# Mobile preset with full HTML report export
bughunter lighthouse https://example.com --preset mobile --save reports/audit.html

# Raw JSON output for script piping
bughunter lighthouse https://example.com --json
```

---

## Security Remediation & Best Practices

1. **Frontend Dependency Management**: Keep all frontend JavaScript dependencies updated. Use tools like `npm audit` or Dependabot to patch known CVEs.
2. **Strict Content Security Policy**: Deploy a strict CSP with `default-src 'self'`, `object-src 'none'`, and cryptographic nonces for inline scripts (`script-src 'nonce-...'`).
3. **Enforce HTTPS & HSTS**: Enforce HTTP Strict Transport Security (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`).
4. **Secure Cookies**: Set `Secure`, `HttpOnly`, and `SameSite=Strict` or `Lax` on all session and sensitive cookies.
