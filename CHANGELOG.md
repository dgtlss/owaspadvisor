# Changelog

## [v2.0.0](https://github.com/dgtlss/owaspadvisor/releases/tag/v2.0.0) — 18 December 2026

OWASP Advisor 2.0 connects Laravel policy checks with review evidence. Save an audit, assign follow-up work and use the same snapshot to generate reports for developers, clients and executives.

### Breaking changes

- Laravel 12 and 13 are supported. Laravel 10 and 11 support has ended. PHP 8.2+ is required for Laravel 12 and PHP 8.3+ for Laravel 13. Enable SimpleXML and Sodium.
- Configuration and Blade views have changed. Back up published copies before upgrading. Version 1 snapshots are excluded from comparisons.
- The PHP namespace is `Dgtlss\OWASPAdvisor`. Custom checks implement `SecurityCheckService::rules()`. The JSON report uses schema 2 and a flat findings array with stable rule IDs.
- Local coverage and scoring have changed. Revisit existing CI thresholds and baselines. Warden handles dependency and deployment scanning separately. Advisor works without Warden.

Follow the [v1 migration guide](docs/upgrade.md) before updating an existing application.

### Added

- Eleven configurable local policies, weighted scoring, coverage, rule explanations and time-limited exceptions.
- Six review profiles and all 345 OWASP ASVS 5.0.0 requirements. Record owners, evidence, due dates and expiry, or map PHPUnit and Pest results to requirements.
- An offline catalogue of 395 advisory checklists across 53 Composer packages. Each identifies the upstream publisher and separates the notice from Advisor's verification guidance. Search by CVE, GHSA or PKSA.
- Optional Warden JSON imports. Audits include only tracked or linked checklists. Imported findings do not change the local policy score or exit code.
- Saved snapshots, comparisons, reviewer acknowledgement and printable HTML reports for three audiences. Console, JSON, SARIF and JUnit output support terminal and CI workflows.
- A composite GitHub Action, GitLab examples, baseline-aware CI checks and opt-in notifications for new high-risk findings.
- A maintainer workflow that checks upstream publications and proposes catalogue changes through draft pull requests. Ambiguous references and new mappings require review.

[Full comparison with v1.1.0](https://github.com/dgtlss/owaspadvisor/compare/v1.1.0...v2.0.0)
