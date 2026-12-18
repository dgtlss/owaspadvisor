# Upgrading to OWASP Advisor 2.0

Version 2 supports Laravel 12 on PHP 8.2+ and Laravel 13 on PHP 8.3+. It requires SimpleXML and Sodium. If you are on Laravel 10 or 11, upgrade the framework first. See [Laravel's support policy](https://laravel.com/docs/13.x/releases#support-policy).

## Upgrading from v1

### 1. Back up your application settings

Work on a branch. Back up the following files outside Laravel's configuration and view directories, then move the v1 copies out of those directories if present.

* `config/owaspadvisor.php`
* `resources/views/vendor/owaspadvisor/`

Keep previous reports private. Version 2 uses a new report schema and excludes old snapshots from comparisons. Clear the cached configuration before updating the package.

### 2. Install the new version

```bash
php artisan config:clear
composer require --dev "dgtlss/owaspadvisor:^2.0"
php artisan owasp:install --profile=web
```

If Advisor is already in your application's production `require` section, omit `--dev` to keep it available after `composer install --no-dev`. Choose the [profile](../README.md#choose-a-review-profile) that fits the application. The installer creates a fresh configuration and refuses to overwrite an existing file.

### 3. Carry over your changes

* **Configuration.** Use the new file as the starting point. Keep the schema marker. Transfer thresholds, storage paths and recipients selectively. Replace individual check switches with [rule IDs](rules.md). Confirm notification destinations before enabling alerts.
* **Views.** The bundled templates work without publishing. For custom views, run `php artisan vendor:publish --tag=owaspadvisor-views` and reapply changes to the new templates. The developer view expects `$report`.
* **Custom PHP checks.** Use the case-sensitive namespace `Dgtlss\OWASPAdvisor`. Resolve the advisor from Laravel's container. Replace the old constructor and `check()` and `getCategory()` implementations with [the new service contract](policies.md#safe-changes-and-custom-rules).
* **JSON consumers.** Check for `schema === 2` and iterate the `findings` array by rule ID. Handle `fail` for a policy violation and `error` for a check that could not complete. Review all [possible outcomes](policies.md#understanding-the-results).
* **CI.** Review the scope of the 11 local policies and update any scripts that depend on v1 scores or category names. For dependency and deployment checks, run [Warden](https://github.com/dgtlss/warden) separately. [Importing its JSON](assessments.md#remediation-and-warden) is optional and keeps its exit status independent of Advisor.

### 4. Verify the migration

```bash
php artisan view:clear
php artisan owasp:doctor
php artisan owasp:audit --save
php artisan owasp:report --save
```

Open the HTML file printed by the last command. Check the selected profile, review unknown results and confirm the report is stored outside the public directory. Rebuild deployment caches as usual. Test your [CI thresholds](ci.md) before creating a new baseline.

## Moving from an early v2 checkout

Reinstall configuration after backing up published files. Route patterns are replaced by review areas, and the new assessment directory must be private. Republish **all** views, including report partials. Use a new report directory when switching from the preview so old snapshots retain their original meaning.

Retire any local overrides, ignores and CI filters for removed rule IDs. Recreate baselines from [the remaining local policies](rules.md). Dependency, platform, source, route and overlapping deployment rules now belong exclusively to Warden. To carry over that coverage use Warden separately and supply its JSON artifact. Standalone Advisor never needs Warden and does not silently assume that omitted checks passed.

### Advisory catalogue 1.1.0

Audit snapshots now include only tracked and linked checklists. Use `owasp:advisories --json` for the full collection. The original two checklists retain their evidence IDs. If you use a locally installed signed catalogue it continues to override bundled guidance. Check its contents before relying on the new entries. Republish customised report views carefully to include the print margins and updated advisory section.

### Advisory catalogue 1.2.0

Checklists now include upstream publications and separate Advisor verification mappings. Eleven conflicting legacy PKSA references were excluded from automatic linking. Use the confirmed GHSA or CVE and package where available. The original Laravel proxy and Livewire guides now direct readers to vendor instructions instead of embedding fix versions. Previous answers for those two changed definitions remain in history and need review. Adding publication dates alone leaves evidence current.

Previously installed signed catalogues remain readable and are labelled as legacy when provenance is unavailable. Newly installed guidance must include the snapshot date, recognised publications and verification mappings. Keep `resources/knowledge/watchlist.json` with the package. Republish the updated views if you customise the reports.
