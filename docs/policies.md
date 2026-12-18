# Policy configuration and scoring

## Understanding the results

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

Start from [the package configuration](../config/owaspadvisor.php). Each category has an `enabled` switch. Use `rules` for individual exceptions such as `'OA-0061' => false`. See the [rule catalogue](rules.md) for IDs, risks, guidance and additional switches.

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

An ordinary audit returns 0 for a completed review. Exit 1 means a severity or score threshold was breached. Exit 2 indicates an operational error, invalid audit options or an incomplete check. CI defaults to high. Both warnings and failures count at or above the threshold. JUnit represents either as a failure independently of the CLI threshold. SARIF omits suppressed findings. See [GitHub Actions and GitLab examples](ci.md).

Review and commit `owasp-baseline.json` after the initial assessment. It stores fingerprints, excluding source text. A fingerprint combines rule, severity, status, relative location, subject and occurrence. Use `owasp:baseline --force` only after reviewing changes. A missing or invalid baseline stops `--new-only`. That option filters displayed findings and the severity gate. Scores, coverage, counts and the saved JSON snapshot still describe the full selection.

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

To register a company policy, implement the service contract and add its class to `custom_checks` or call `app(\Dgtlss\OWASPAdvisor\OWASPAdvisor::class)->register([CompanyChecks::class])` from a provider.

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
