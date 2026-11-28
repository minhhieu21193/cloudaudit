# Upwork portfolio entry

**Title** (60 characters)

AWS Cost & Security Audit CLI: Read-Only Review With Fixes

**Description**

A Go command-line tool I use for fixed-scope AWS reviews: with a read-only cross-account role, it runs 16 cost and security checks across regions and produces an HTML/PDF report with evidence, estimated monthly waste and a ready-to-run fix command for every finding. Read-only access is enforced in code and verified by tests, so clients can grant access with confidence. A built-in demo mode shows the full report without touching any AWS account. On 2026-11-28 it scanned a real AWS account read-only (all 16 checks, findings by severity, no account data shown).

**Skills** (5)

- Amazon Web Services
- Go
- Cloud Security
- AWS CloudFormation
- Cost Optimization

**Thumbnail**

`docs/img/report-summary.png`: the summary cards (estimated monthly waste and findings by severity) read well at thumbnail size. Use `docs/img/real-account-scan.png` as the second image: the real-account scan of 2026-11-28, account ID redacted (`examples/real-account-scan.html`).

**Links**

- Repository: https://github.com/minhhieu21193/cloudaudit
- Sample report: `examples/sample-report.html` in the repository
- Real-account report (redacted): `examples/real-account-scan.html` in the repository
