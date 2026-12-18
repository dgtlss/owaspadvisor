# OWASP Advisor for Laravel

Review an application's effective configuration, registered routes, dependency metadata and selected PHP and Blade patterns from Artisan. The 52 built-in rules map to the [OWASP Top 10 for 2025](https://owasp.org/Top10/2025/). Reports describe the evidence available in the environment where the command ran. They cannot certify compliance or determine whether an application is secure.

**v2 requires Laravel 12 or 13, PHP 8.2+ compatible with your framework, and SimpleXML.** See the [upgrade guide](docs/upgrade.md) before replacing v1.

## First audit

After a v2 release, install through Composer. To work from this local branch before publication, follow the [local development instructions](CONTRIBUTING.md).

```bash
composer require --dev dgtlss/owaspadvisor:^2.0
php artisan owasp:install
php artisan owasp:doctor
php artisan owasp:audit
php artisan owasp:explain OA-0021
```

Laravel discovers the provider automatically. Publishing the configuration is optional. The installer prompts for a route profile and refuses to overwrite an existing file. Pass `--profile=api` to select a profile directly. Use `owasp:info` to explore categories and `owasp:explain` to list registered rules.

![Example assessment of a fresh Laravel application](docs/report.png)

## Reports

```bash
php artisan owasp:audit --format=json > audit.json
php artisan owasp:audit --format=html --save
php artisan owasp:history
php artisan owasp:compare
php artisan owasp:report --format=html --save
```

Choose console, JSON, self-contained HTML, SARIF 2.1.0 or JUnit XML. The HTML report includes evidence, filters, dark mode and print styles. Use **Print or save PDF** to print the visible selection with details expanded. Set `reporting.brand` to your organisation's name. For a custom template publish `owaspadvisor-views` with `php artisan vendor:publish --tag=owaspadvisor-views`.

Saving records the full JSON snapshot under `storage/security-reports` plus the selected HTML, XML or SARIF output. Reports can contain application identifiers, paths, route names and exception justifications. Restrict access, set a retention policy and keep them outside the public directory. History compares the same environment, profile and selection of rule IDs. Review policy changes when interpreting score differences.

## What results mean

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

* Profiles select protected routes. Web and Filament include admin paths, API covers `api/private/*`, SaaS adds billing and dashboard routes, commerce includes orders and accounts, and custom starts empty. Set `protected_routes` and `public_routes` to URI patterns without a leading slash. Strict mode checks authentication on every non-exempt route. Register custom resolved middleware class names in `auth_middleware`. Controller policies and upstream controls may require manual review.
* The shared index reads PHP and Blade files under `checks.injection.scan_directories`, relative to the application root. PHP rules inspect syntax trees. Blade rules use text patterns. These checks have limited context, including for macros, aliases, shared clients and framework defaults. They do not trace data flow or execute source files. Review the reported locations.
* Debug, URL, cookie and optional integration policies use the production environment. Check the actual deployed configuration in a controlled job. Changing APP_ENV in a test build does not reproduce infrastructure controls. Supply an associative response header snapshot via `observed_headers`. Empty snapshots yield unknown. The tool sends no HTTP probes.
* To enable dependency advisories, set `checks.supply_chain.check_composer_audit` to true. This runs [Composer audit](https://getcomposer.org/doc/03-cli.md#audit) on the lock file and may contact configured repositories. To reuse a fresh JSON artifact, also set `composer_audit_file` to its absolute path. The project is responsible for matching artifacts to its lock file. Local lock validation requires Composer on PATH. Review `support_until` against the [Laravel support policy](https://laravel.com/docs/13.x/releases#support-policy) when upgrading.
* Optional ecosystem checks run only for installed packages in production. They review selected defaults, gate registration or integration markers. Confirm actual authorisation, token policies, overrides and delivery in application tests.

## CI and baselines

```bash
php artisan owasp:audit --ci --fail-on=high --min-score=85
php artisan owasp:audit --only=A01,A02,OA-0041 --format=sarif
php artisan owasp:baseline
php artisan owasp:audit --ci --new-only
```

An ordinary audit returns 0 for a completed review. Exit 1 means a severity or score threshold was breached. Exit 2 indicates an operational error, invalid audit options or an incomplete check. CI defaults to high. Both warnings and failures count at or above the threshold. JUnit represents either as a failure independently of the CLI threshold. SARIF omits suppressed findings. See [GitHub Actions and GitLab examples](docs/ci.md).

Review and commit `owasp-baseline.json` after the initial assessment. It stores fingerprints, excluding source text. A fingerprint combines rule, severity, status, relative location, subject and occurrence. Source findings use a hash of the trimmed line so moving it usually preserves identity. Use `owasp:baseline --force` only after reviewing changes. A missing or invalid baseline stops `--new-only`. That option filters displayed findings and the severity gate. Scores, coverage, counts and the saved JSON snapshot still describe the full selection.

For temporary exceptions add an entry to `ignore` in the configuration.

```php
'ignore' => [
    [
        'rule' => 'OA-0051',
        'path' => 'app/Services/LegacyService.php',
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

Run the scheduler where the package is installed. For deployments using `composer install --no-dev`, use a separate review job with the package available, or explicitly add the package as a runtime dependency. Use persistent private storage to compare runs. Notifications are opt-in, through `--notify` or `reporting.notify_on_high_risk`. They save a snapshot and send a summary for unsuppressed high or critical issues absent from both the baseline and the preceding matching report.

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
