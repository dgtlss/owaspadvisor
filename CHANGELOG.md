# Changelog

## Unreleased — 2.0.0

* Expanded offline guidance to 395 advisory checklists across 53 packages. Added package, category, text and evidence filters, CVE/GHSA/PKSA lookup and package-specific Warden links.
* Added upstream provenance, a GitHub-reviewed filter, related OWASP guidance and a maintainer workflow that opens draft PRs for refreshes and withdrawals. Conflicting references are held for review.
* Limited audit reports to tracked and linked advisory checklists and added 16 mm print margins for all audiences.
* Introduced independently selectable policy rules, typed findings, configuration profiles and application review profiles.
* Removed overlapping dependency, source and deployment scans from the v2 preview. Import optional Warden artifacts for external evidence.
* Added complete ASVS 5.0.0 data, JUnit mapping, time-limited manual reviews, privacy and tenancy checklists, maturity, audience reports, sign-off and signed catalogue updates.
* Added weighted scoring, coverage, expiring suppressions, baselines, comparisons and notifications.
* Added SARIF, JUnit, a printable interactive HTML report and automation exit codes.
* Added a composite GitHub Action, CI examples and framework matrix testing.
* Fixed PSR-4 case mismatches and package discovery. Removed generated dependencies and the application namespace mapping.
* Changed the service contract, JSON schema, published view, configuration defaults and supported Laravel versions. Follow the [upgrade guide](docs/upgrade.md).
