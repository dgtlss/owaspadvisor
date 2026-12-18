# OWASP Advisor for Laravel

Track security requirements, review evidence and turn vendor advisories into application-level follow-up. Advisor runs offline with Laravel. The built-in assessment covers the [OWASP Top 10 for 2025](https://owasp.org/Top10/2025/) and all 345 [ASVS 5.0.0 requirements](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release).

[Warden](https://github.com/dgtlss/warden) is optional. It owns dependency and source scanning, deployment configuration checks and release decisions. Advisor can read its JSON artifacts without installing or running Warden. No Warden findings enter the Advisor score or exit code.

**v2 requires Laravel 12 or 13, PHP 8.2+ compatible with your framework, SimpleXML and Sodium.** See the [upgrade guide](docs/upgrade.md) before replacing v1.

## First audit

After a v2 release, install through Composer. To work from this local branch before publication, follow the [local development instructions](CONTRIBUTING.md).

```bash
composer require --dev dgtlss/owaspadvisor:^2.0
php artisan owasp:install
php artisan owasp:doctor
php artisan owasp:audit
php artisan owasp:explain OA-0043
```

Laravel discovers the provider automatically. Publishing the configuration is optional. The installer prompts for an assessment profile and refuses to overwrite an existing file. Pass `--profile=api` to select a profile directly. Use `owasp:info` to explore categories and `owasp:explain` to list registered rules.

![Example assessment of a fresh Laravel application](docs/report.png)

## Review an application

```bash
php artisan owasp:review --list
php artisan owasp:review --profile=saas --area=tenancy
php artisan owasp:review --area=privacy
php artisan owasp:asvs --level=2 --details
php artisan owasp:advisories --package=livewire/livewire
php artisan owasp:advisories CVE-2025-54068
php artisan owasp:coverage
php artisan owasp:maturity
```

Start with a profile, assign owners, attach evidence references and map existing PHPUnit or Pest results. Run `owasp:audit --profile=saas --level=2 --save` to capture the result. The local score, profile maturity and ASVS verification counts measure different things. None establishes security or certification.

Read the [assessment guide](docs/assessments.md) for test mapping, coverage, advisory response, Warden imports and scoring. The [knowledge guide](docs/knowledge.md) covers offline use, signing and rollback.

## Advisory follow-up

The [offline catalogue](docs/advisories.md) links each checklist to GitHub-reviewed records or published notices from recognised package maintainers. Packagist supplies cross-references. Use the linked notices for affected versions and official fixes.

Advisor supplies application-level verification questions and related OWASP ASVS and Cheat Sheet references. The [refresh workflow](docs/knowledge.md) runs in the package repository. Your application receives the reviewed snapshot through Composer.

```bash
php artisan owasp:advisories --reviewed --search="recovery" --category=A07
php artisan owasp:advisories --tracked --pending
php artisan owasp:advisories --warden=storage/warden.json --linked
```

Only the last command needs a Warden report. Find a guide by CVE, GitHub advisory ID or Packagist ID. Audits include guides with a matching Warden finding, recorded review or mapped test. Catalogue size has no effect on your score.

## Reports

```bash
php artisan owasp:audit --format=json > audit.json
php artisan owasp:audit --format=html --save
php artisan owasp:history
php artisan owasp:compare
php artisan owasp:report --audience=client --save
php artisan owasp:report --audience=executive --save
php artisan owasp:report --audience=developer --save
```

Use `owasp:report --snapshot=NAME` to select a saved audit by filename. Record a reviewer acknowledgement using `--sign-off="Review team"` on the selected snapshot. Acknowledgements are local records bound to the report digest. They have no identity verification or legal signature semantics. Client and executive summaries support HTML and JSON. The developer view includes private evidence.

Choose console, JSON, self-contained HTML, SARIF 2.1.0 or JUnit XML. The HTML report includes evidence, filters, dark mode and print styles. Use **Print or save PDF** to print the visible selection with details expanded. Set `reporting.brand` to your organisation's name. For a custom template publish `owaspadvisor-views` with `php artisan vendor:publish --tag=owaspadvisor-views`.

Saving records the full JSON snapshot under `storage/security-reports` plus the selected HTML, XML or SARIF output. Reports can contain application identifiers, paths, route names and exception justifications. Restrict access, set a retention policy and keep them outside the public directory. History compares the same environment, profile and selection of rule IDs. Review policy changes when interpreting score differences.

## What local policy results mean

| Outcome | Interpretation |
| --- | --- |
| Pass | The measured policy passed or the selected pattern was absent |
| Fail | The observed value violates the specified policy |
| Warning | Manual review is needed, including possible compensating controls |
| Skipped | Disabled or inapplicable |
| Unknown | Insufficient evidence |
| Error | The check could not finish |

Weights for low, medium, high and critical rules are 1, 3, 6 and 10. Each evaluated rule contributes once. A failure loses its full weight and a warning loses half. The remaining percentage rounds to a whole number. Critical findings cap the overall score at 59. Grades A, B, C and D start at 90, 80, 70 and 60. Lower scores receive F. With no evaluated rules the score is null. Only pass, warning and fail outcomes contribute. Coverage counts scored rules out of selected rules. Status and severity totals count individual results and findings respectively.

## Configure the review

Start from [the package configuration](config/owaspadvisor.php). Each category has an `enabled` switch. Use `rules` for individual exceptions such as `'OA-0061' => false`. See the [rule catalogue](docs/rules.md) for IDs, risks, guidance and additional switches.

* Profiles select review areas. Web includes application and privacy. SaaS adds tenant isolation, Filament adds administration, API adds token workflows and commerce adds order and payment scenarios. Custom starts with the application area.
* Advisor has eleven local policies for independent evidence, including supplied response headers, password defaults, session lifetime, log retention and design documentation. Empty header snapshots yield unknown. Advisor sends no HTTP probes.
* Use `owasp:audit --warden=storage/warden.json --save` to include Warden evidence. Use the Warden CLI separately for dependency and deployment decisions.
* Use `owasp:review --area=advisory --list` to see follow-up IDs. The advisory library is curated and has no dependency detection.

## Local policy thresholds and baselines

These commands cover the local policy rules and custom checks only. ASVS and review evidence are included in full JSON and HTML snapshots. JUnit and SARIF output describe local rules only.

```bash
php artisan owasp:audit --ci --fail-on=high --min-score=85
php artisan owasp:audit --only=A02,A04,OA-0072 --format=sarif
php artisan owasp:baseline
php artisan owasp:audit --ci --new-only
```

An ordinary audit returns 0 for a completed review. Exit 1 means a severity or score threshold was breached. Exit 2 indicates an operational error, invalid audit options or an incomplete check. CI defaults to high. Both warnings and failures count at or above the threshold. JUnit represents either as a failure independently of the CLI threshold. SARIF omits suppressed findings. See [GitHub Actions and GitLab examples](docs/ci.md).

Review and commit `owasp-baseline.json` after the initial assessment. It stores fingerprints, excluding source text. A fingerprint combines rule, severity, status, relative location, subject and occurrence. Source findings use a hash of the trimmed line so moving it usually preserves identity. Use `owasp:baseline --force` only after reviewing changes. A missing or invalid baseline stops `--new-only`. That option filters displayed findings and the severity gate. Scores, coverage, counts and the saved JSON snapshot still describe the full selection.

For temporary exceptions add an entry to `ignore` in the configuration.

```php
'ignore' => [
    [
        'rule' => 'OA-0043',
        'path' => 'config/hashing.php',
        'reason' => 'Reviewed by the payments team during migration',
        'expires' => '2027-03-01',
    ],
],
```

Paths are optional and support wildcards. Exceptions last through the specified day. Suppression excludes a finding from severity gates and notifications. Baselines and exceptions leave the measured score unchanged. Review both files in code review.

## Scheduled summaries

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('owasp:audit --notify')
    ->weeklyOn(1, '08:00')
    ->withoutOverlapping();
```

Run the scheduler where the package is installed. For deployments using `composer install --no-dev`, use a separate review job with the package available, or explicitly add the package as a runtime dependency. This schedule sends local policy summaries only. Use persistent private storage to compare runs. Notifications are opt-in, through `--notify` or `reporting.notify_on_high_risk`. They save a snapshot and send a summary for unsuppressed high or critical issues absent from both the baseline and the preceding matching report.

Choose `reporting.notification_channels` from mail, slack, discord and teams. Configure `OWASP_MAIL`, `OWASP_SLACK_WEBHOOK`, `OWASP_DISCORD_WEBHOOK` or `OWASP_TEAMS_WEBHOOK`. Webhooks must accept HTTPS JSON with a text field for Slack and Teams, or content for Discord. Configure Teams Workflows to accept that payload. Set `reporting.notification` to a Laravel notification class accepting a summary string for custom mail. Subscribe to `Dgtlss\OWASPAdvisor\Reporting\AuditCompleted` for other integrations. The event carries the complete report. Treat it as private.

## Safe changes and custom rules

`php artisan owasp:fix --dry-run` previews the one supported edit, changing a literal APP_DEBUG=true or 1 to false. Running without the flag requires interactive confirmation. It creates a private environment backup under `storage/app/private/owaspadvisor`. Restore it to the original environment path to undo the edit, then refresh configuration caches. Protect and remove old backups. External environment settings can override the file.

To register a company policy, implement the service contract and add its class to `custom_checks` or call `app(OWASPAdvisor::class)->register([CompanyChecks::class])` from a provider.

```php
use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity;

final class CompanyChecks implements SecurityCheckService
{
    public function rules(): iterable
    {
        yield new Rule(
            'TEAM-001', 'A07', Severity::Medium, 'Staff session duration',
            'Long idle sessions extend access on shared devices.',
            'Set the staff session lifetime to 30 minutes or less.',
            fn () => config('session.lifetime') > 0 && config('session.lifetime') <= 30,
            'config/session.php', 'session'
        );
    }
}
```

Return true, false, null, a typed `Finding` or a list of findings. Null means unknown and an empty list passes. Provide stable subject identifiers for multiple findings and keep sensitive values out of messages. Use `app(\Dgtlss\OWASPAdvisor\OWASPAdvisor::class)->audit()` for the typed result or `runSecurityAudit()` for schema 2.

See [contributing](CONTRIBUTING.md), [security reporting](SECURITY.md) and the [changelog](CHANGELOG.md).
