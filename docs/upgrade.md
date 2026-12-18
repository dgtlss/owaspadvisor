# Upgrading to v2

1. Upgrade to a supported Laravel 12 or 13 release and install SimpleXML and Sodium. Follow the [framework support policy](https://laravel.com/docs/13.x/releases#support-policy). Laravel 10 and 11 are outside the v2 test matrix and dependency constraints.
2. Back up any published config and Blade overrides outside the application config and view paths. Remove the v1 copies before publishing v2. In particular, v1 enabled reporting and notification settings that were previously unused. The provider disables automatic alerts when loading configuration without the v2 schema marker. Composer audits belong to Warden. Keep the marker when publishing. Review destinations before enabling notifications.
3. Upgrade the Composer dependency, refresh autoloading, run `php artisan config:clear`, then run `php artisan owasp:install`. Transfer thresholds, paths, algorithms and recipients selectively. Replace old per-check switches with the IDs in [the catalogue](rules.md). Review production-only checks against the right environment.
4. Refresh any published report view using `php artisan vendor:publish --tag=owaspadvisor-views` after moving aside the old copy. The view now takes `$report`. Clear stale compiled views and rebuild deployment caches.
5. Use the case-sensitive namespace `Dgtlss\OWASPAdvisor`. Resolve the advisor from Laravel. Remove direct constructor injection of config, database and string services. Replace old `check()` and `getCategory()` services and the removed abstract base with `SecurityCheckService::rules()`.
6. Consumers of `runSecurityAudit()` and JSON should check `schema === 2`. Iterate `findings` by stable ID instead of using nested category and check names. Use `fail` for a violated policy and `error` for execution errors. Old snapshots remain on disk and are excluded from comparisons.
7. Run `owasp:doctor`, review the first report and test the desired CI gates before enabling a baseline. A lower coverage count indicates evidence gaps. Confirm each exception has a responsible owner and an expiry.

## Moving from an early v2 checkout

Reinstall configuration after backing up published files. Route patterns are replaced by review areas, and the new assessment directory must be private. Republish **all** views, including report partials. Use a new report directory when switching from the preview so old snapshots retain their original meaning.

Retire any local overrides, ignores and CI filters for removed rule IDs. Recreate baselines from [the remaining local policies](rules.md). Dependency, platform, source, route and overlapping deployment rules now belong exclusively to Warden. To carry over that coverage use Warden separately and supply its JSON artifact. Standalone Advisor never needs Warden and does not silently assume that omitted checks passed.

### Advisory catalogue 1.1.0

Audit snapshots now include only tracked and linked checklists. Use `owasp:advisories --json` for the full collection. The original two checklists retain their evidence IDs. If you use a locally installed signed catalogue it continues to override bundled guidance. Check its contents before relying on the new entries. Republish customised report views carefully to include the print margins and updated advisory section.

### Advisory catalogue 1.2.0

Checklists now include upstream publications and separate Advisor verification mappings. Eleven conflicting legacy PKSA references were excluded from automatic linking. Use the confirmed GHSA or CVE and package where available. The original Laravel proxy and Livewire guides now direct readers to vendor instructions instead of embedding fix versions. Previous answers for those two changed definitions remain in history and need review. Adding publication dates alone leaves evidence current.

Previously installed signed catalogues remain readable and are labelled as legacy when provenance is unavailable. Newly installed guidance must include the snapshot date, recognised publications and verification mappings. Keep `resources/knowledge/watchlist.json` with the package. Republish the updated views if you customise the reports.
