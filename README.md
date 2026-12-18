# OWASP Advisor for Laravel

Run a security review from Artisan, see which checks need evidence, and share a report with your team. Advisor runs locally and works offline. It includes 11 Laravel policy checks, review questions mapped to the [OWASP Top 10](https://owasp.org/Top10/2025/) and all 345 requirements from [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release).

**Upgrading from v1?** Read the [migration guide](docs/upgrade.md) first. Version 2 changes framework support, published configuration, custom checks and JSON output.

## Run your first audit

Use Laravel 12 with PHP 8.2+ or Laravel 13 with PHP 8.3+. Both require the SimpleXML and Sodium extensions.

Run these commands from the root of your Laravel app.

```bash
composer require --dev "dgtlss/owaspadvisor:^2.0"
php artisan owasp:doctor
php artisan owasp:audit --save
php artisan owasp:report --save
```

Laravel discovers the package automatically. The default `web` profile works without publishing configuration. The last command prints the path to a self-contained HTML report. Open it in a browser to filter findings or choose **Print or save PDF**.

![Example Laravel audit showing the policy score, coverage and individual findings](docs/report.png)

### Read the results

Start with **coverage** alongside the score. In the example above, 5 of 11 rules contributed to the score. Five checks lacked evidence and one was skipped. An unknown result means Advisor needs more information, such as response headers captured by a test.

To understand a finding, pass its rule ID to `owasp:explain`. After making changes, save a second audit and compare the two runs.

```bash
php artisan owasp:explain OA-0076
php artisan owasp:audit --save
php artisan owasp:compare
```

Comparisons use matching audit scopes. The [policy reference](docs/rules.md) lists every built-in check and its suggested remediation.

## Choose a review profile

Run `php artisan owasp:install` to choose a profile and create `config/owaspadvisor.php`. The installer leaves an existing file untouched. For a single review, pass a profile directly to a command.

| Profile | Review areas |
| --- | --- |
| `web` (default) | Application security and privacy |
| `api` | Web plus API authentication and token handling |
| `saas` | Web plus tenant isolation and offboarding |
| `filament` | Web plus administrative permissions |
| `commerce` | Web plus orders, refunds and payments |
| `custom` | Application security, with additional areas selected in configuration |

For example, list the tenant isolation questions, review one interactively, then save the updated assessment.

```bash
php artisan owasp:review --profile=saas --area=tenancy --list
php artisan owasp:review TENANT-1 --profile=saas
php artisan owasp:audit --profile=saas --save
```

Reviews belong to the application, environment and profile. Keep the same profile across commands. Each answer records an owner, an evidence reference and an expiry date. You can also [map PHPUnit or Pest results](docs/assessments.md#test-coverage) to requirements.

### Check verification progress

Use ASVS level 1 for an initial review. Levels 2 and 3 include the lower levels. Advisor tracks evidence for each requirement, so you can see what still needs verification.

```bash
php artisan owasp:asvs --profile=saas --level=1 --details
php artisan owasp:coverage --profile=saas
php artisan owasp:maturity --profile=saas
```

## Review an advisory

Look up a CVE, GitHub advisory or Packagist ID to see the upstream notice and Advisor's verification checklist.

```bash
php artisan owasp:advisories CVE-2025-54068
php artisan owasp:advisories --package=laravel/framework --reviewed
php artisan owasp:advisories --tracked --pending
```

The [offline catalogue](docs/advisories.md) distinguishes GitHub-reviewed records from published maintainer notices. Follow the linked source for affected versions and official fixes. **Pending** means a checklist is open. It does not establish that your application is affected.

[Warden](https://github.com/dgtlss/warden) is optional. If you already use it for dependency and deployment checks, import its JSON report to connect findings to checklists.

```bash
php artisan owasp:audit --warden=storage/warden.json --save
php artisan owasp:advisories --warden=storage/warden.json --linked
```

Advisor never runs Warden. Warden findings stay separate from Advisor's score and exit code. Only tracked or linked checklists appear in audits. Catalogue updates arrive through Composer releases.

## Share a report

Generate reports from the latest saved audit for the current application and environment.

| Audience | Command | Contents |
| --- | --- | --- |
| Developer | `php artisan owasp:report --save` | Findings, private evidence and verification details |
| Client | `php artisan owasp:report --audience=client --save` | Follow-up actions, owners and a control register |
| Executive | `php artisan owasp:report --audience=executive --save` | Score, coverage and outstanding work |

Use `php artisan owasp:history` to list saved audits. Add `--snapshot=FILENAME` to select one explicitly, especially when switching profiles. Keep `storage/security-reports` private and review the contents before sharing. Each saved audit includes a full JSON snapshot.

## Run in CI

```bash
php artisan owasp:audit --ci --fail-on=high --min-score=85
```

The command exits with `0` on success, `1` when a local policy threshold is breached, or `2` for invalid options, an operational failure or a check error. Both warnings and failures count towards the severity threshold. The policy score, review maturity and ASVS verification counts are separate measures.

Use `--format=json` for a full assessment or `--format=sarif` and `--format=junit` for local policy results. See the [GitHub Actions and GitLab examples](docs/ci.md) for complete workflows.

## Documentation

| Guide | Topics |
| --- | --- |
| [Assessments](docs/assessments.md) | ASVS levels, test mapping, maturity and sign-off |
| [Policies and configuration](docs/policies.md) | Scoring, baselines, exceptions, notifications and custom rules |
| [Catalogue sources](docs/knowledge.md) | Upstream records, automated refreshes and optional signed updates |
| [Upgrade guide](docs/upgrade.md) | Migrating from v1 and early v2 builds |

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a security issue](SECURITY.md)
