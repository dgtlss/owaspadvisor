# Application assessments

## First review

Run these commands in a Laravel application with the package installed. Each review is scoped to the app name, environment and profile. Set the profile in config or pass the same override to each command.

```bash
php artisan owasp:review --profile=saas --area=tenancy --list
php artisan owasp:review TENANT-1 --profile=saas --status=verified --owner="Engineering" --evidence="QA-120" --days=90
php artisan owasp:review DATA-3 --profile=saas --status=failed --owner="Data team" --evidence="QA-121" --due=2027-03-01
php artisan owasp:asvs --profile=saas --level=1
php artisan owasp:audit --profile=saas --level=1 --save
php artisan owasp:report --audience=client --save
```

The interactive interview defaults to the application area. Other areas include privacy, tenancy, administration, api, commerce, advisory and asvs. Select a matching profile for optional areas. When installed, stancl/tenancy and spatie/laravel-multitenancy add worker lifecycle guidance to TENANT-4. These prompts ask for test evidence. They never switch tenants or query customer data.

Use verified, failed, insufficient or not-applicable with an owner and supporting reference. Use insufficient for missing provider evidence, even if the service is managed externally. Expiry is inclusive and defaults to 90 days. A due date tracks remediation independently. New responses replace current answers. Save snapshots to retain the record of earlier decisions. A changed definition invalidates existing evidence.

## Verification standard

The level includes lower levels. ASVS 5.0.0 has 70 level 1 requirements, 253 through level 2 and 345 through level 3. Use the exact versioned ID from the list to review one requirement.

```bash
php artisan owasp:asvs --level=3 --details
php artisan owasp:review v5.0.0-1.1.1 --status=insufficient --owner=Engineering --evidence=REVIEW-17
php artisan owasp:asvs --level=2 --json
```

Manual means current reviewer evidence. Automatic means all explicitly mapped tests passed. Failed, expired, changed, insufficient, awaiting and not-applicable remain separate. A passing local policy or an empty Warden report never verifies an ASVS requirement. Test authors must justify the scope of their mappings. See the [ASVS dataset attribution and licence](../resources/knowledge/NOTICE.md).

## Test coverage

Set the following inside `assessment.tests` in the package configuration. Match the exact JUnit class and name. The class attribute takes priority over classname. Use the full name including any data set suffix.

```php
'tests' => [
    'AUTH-1' => ['Tests\\Feature\\RecoveryTest::test_reset_link_expires'],
    'TENANT-1' => [
        'Tests\\Feature\\TenantTest::test_other_tenant_cannot_read',
        'Tests\\Feature\\TenantTest::test_other_tenant_cannot_update',
    ],
],
```

```bash
vendor/bin/phpunit --log-junit storage/results.xml
# Or use vendor/bin/pest --log-junit storage/results.xml
php artisan owasp:coverage --profile=saas --junit=storage/results.xml
php artisan owasp:coverage --profile=saas --level=2 --json
```

Import a complete run for the selected profile. Each import replaces previous test evidence for that scope. The XML stays local. Advisor stores the file digest, modification time, test identities and outcomes. Files over 16 MiB, malformed XML and DTDs are rejected. An unsuccessful import leaves earlier evidence intact. Check the exit status before continuing.

The coverage numerator counts requirements with a unique current pass for every mapped test. The denominator is the complete group, including unmapped requirements. Skipped, missing, zero-assertion and duplicate results cannot grant a pass. A current failing test overrides a positive review, and a passing test cannot close an explicit current manual failure. Changed mappings and stale artifacts are identified separately. The default freshness window is 24 hours, based on the JUnit file modification time. Use artifacts from trusted CI for the same revision. Advisor cannot establish their provenance.

## Remediation and Warden

```bash
php artisan warden:audit --format=json-v2.1 --output-file=storage/warden.json
php artisan owasp:audit --warden=storage/warden.json --save
php artisan owasp:advisories --warden=storage/warden.json --pending
php artisan owasp:advisories CVE-2025-54068
php artisan owasp:review CVE-2025-54068.PATCH --status=verified --owner=Release --evidence=DEPLOY-217
php artisan owasp:advisories --resolved
```

The first command belongs to Warden. You can obtain that artifact from another build or omit it entirely. To reuse a specific file set `assessment.warden` to an absolute path. A command-line input applies only to that invocation and its saved snapshot. Preserve Warden's own exit code in CI. Advisor never invokes Warden, installs packages, resolves affected versions or reuses the Warden gate as its own.

Advisor accepts Warden full JSON 2.0.0 and 2.1.0 and flags warden.partial.v1. It rejects unsupported schemas including redacted reports without fingerprints. It displays reported audit coverage, original rule IDs and unique fingerprints. Matching fingerprints with conflicting details fail import. Source-specific category mappings are guidance. Unrecognised IDs may remain unmapped. Errors, partial scope, age and inconsistent counts are shown as limitations. Check the artifact's project, revision, profile, scope and timestamp before use.

The offline catalogue provides two initial application follow-ups, derived from [Laravel's proxy advisory](https://github.com/laravel/framework/security/advisories/GHSA-584h-q53v-xhgf) and [Livewire's component advisory](https://github.com/advisories/GHSA-29cq-5w36-x7w3). Pending means the checklist is open. It does not establish exposure. A matching package and CVE or GHSA reference associates a Warden finding with the checklist. Unmatched findings remain in the external report. A checklist closes only with current manual, mapped test or reasoned inapplicability evidence for every step and no corresponding finding in the supplied report. Closure documents a review decision, never independent confirmation that a patch was deployed.

## Maturity and reporting

Advisor's maturity model uses current profile controls only, excluding documented inapplicability from the denominator. No applicable controls yields zero percent. The policy score and ASVS evidence remain separate.

| Level | Requirements |
|---|---|
| 1 Initial | Starting point |
| 2 Managed | At least 25% verified |
| 3 Defined | At least 60% verified and no failed controls |
| 4 Verified | Level 3, at least 90% verified and some automatic verification |
| 5 Continuous | Level 4, all applicable controls verified, alerting and recovery verified and current tests for at least half of applicable controls |

This is a local indicator, independent of OWASP certification. The developer HTML and JSON include private evidence and Warden details. Client briefs include action owners, due dates and control summaries. Executive briefs omit individual actions. Both briefs include aggregate evidence, changes, sign-off and Warden scope when present. A reviewer name, custom guidance or owner can contain personal data. Inspect before sharing.

Reports are historical snapshots. Select the saved filename explicitly before signing or exporting, especially when several profiles share storage. A sign-off acknowledges the digest of that snapshot, cannot be overwritten through the command, and does not authenticate the reviewer. Re-run the audit after evidence changes.
