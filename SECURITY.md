# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

SENTINEL is a cybersecurity platform — security is our top priority.

### Steps to Report

1. **Do NOT file a public GitHub issue** for security vulnerabilities.
2. Email details to: **security@sentinel-platform.io**
3. Encrypt sensitive details using our PGP key (available on our website).
4. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Affected versions
   - Any proof-of-concept code (if available)

### What to Expect

- **Acknowledgment**: Within 24 hours of report
- **Validation**: Within 72 hours — we will confirm the vulnerability
- **Fix timeline**: Critical issues — 7 days / High — 14 days / Medium — 30 days
- **Disclosure**: Coordinated disclosure after the fix is deployed

### Scope

In-scope:
- All SENTINEL modules (6 modules, 7 languages)
- API Gateway and backend services
- Helm chart configurations
- Terraform infrastructure code

Out-of-scope:
- Third-party dependencies (report to respective maintainers)
- Infrastructure running modified/forked versions

## Bug Bounty

We participate in coordinated vulnerability disclosure programs for government and enterprise partners. Contact security@sentinel-platform.io for details.

## Security Features

- **Immutable infrastructure**: All deployments via GitOps (ArgoCD)
- **Zero-trust networking**: Mutual TLS between services
- **Encryption at rest**: AES-256 for all data stores
- **Encryption in transit**: TLS 1.3 for all API traffic
- **SBOM generation**: Software Bill of Materials for every build
- **Supply chain security**: Signed commits, dependency auditing, container scanning
