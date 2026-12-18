# Maintaining guidance

Advisor ships a versioned [offline snapshot](../resources/knowledge/guidance.json). Normal audits, reviews and reports never call an advisory service. Applications receive new snapshots through Composer releases. The ASVS dataset ships separately.

## Maintaining the advisory catalogue

Use the [package index](advisories.md) to inspect the sources behind a checklist.

* [GitHub-reviewed advisories](https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database) are the primary source. We require a reviewed Composer record, a GitHub review date and a matching package.
* Published maintainer notices can appear before GitHub review. We accept them only from the repository and package pairs in the [watchlist](../resources/knowledge/watchlist.json). The CLI and reports label these separately. Check the maintainer's current instructions for fixes and affected versions.
* [Packagist](https://packagist.org/apidoc#list-security-advisories) supplies package-specific PKSA references. A reference must resolve to a single supported checklist for that package. Conflicts go to the [review queue](../tools/catalogue/review.json).
* Advisor authors the verification focus, questions, OWASP category and related [ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release) and [Cheat Sheet Series](https://cheatsheetseries.owasp.org/) references. These are suggested controls. Neither GitHub nor OWASP endorses the mapping. A completed checklist does not establish ASVS compliance.

The snapshot stores upstream publication and modification dates. Its `synced_at` value records the UTC time of the refresh that changed the shipped data. Unchanged runs keep the previous snapshot and version. For the most recent check see the [Actions history](https://github.com/dgtlss/owaspadvisor/actions/workflows/catalogue.yml). This is a selected collection and can lag newly published notices.

### Refresh and review

The [workflow](../.github/workflows/catalogue.yml) reconciles the entire watchlist daily at 05:23 UTC on the default branch. GitHub requires [scheduled and manually dispatched workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) to exist on the default branch. Pushes to `v2` that change the tooling, watchlist or workflow run a read-only preview. They upload the proposed snapshot, index and review queue as an Actions artifact.

On the default branch, a changed snapshot opens a draft pull request against the default branch. The workflow names its branch `automation/advisory-catalogue-<digest>` using the snapshot, index and review queue, excluding the collection timestamp. Leaving a merged branch in place does not block future updates.

* There is at most one open catalogue proposal at a time. While it is open, the latest files are available in the workflow artifact. After the PR closes, the next run checks for further changes. Closing a draft without merging suppresses another proposal for the same content.
* If a push succeeded but PR creation failed, rerunning can reuse the branch. Conflicting changes require manual review. The workflow never force-pushes or deletes a branch.
* The repository variable `ADVISOR_OPEN_PRS=true` enables drafts. [GitHub groups PR creation and approval in one Actions permission](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository). The default token remains read-only. Only the proposal job requests write access. It never approves, merges, tags or releases. Set the variable to `false` to publish a comparison link instead.
* GitHub may [require a maintainer to approve CI runs on the draft](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow). The refresh job runs the catalogue and package tests before opening the PR.

For a manual refresh in a checkout use Python 3.9+, curl, an authenticated GitHub CLI supporting `gh api --paginate --slurp`, and the normal Composer development dependencies. The fetch uses the public [global](https://docs.github.com/en/rest/security-advisories/global-advisories) and [repository](https://docs.github.com/en/rest/security-advisories/repository-advisories) advisory APIs. No target application, lockfile, Warden installation or signing key is needed.

```bash
python3 -m unittest discover -s tools/catalogue
python3 tools/catalogue/sync.py
composer rules
composer test
git diff -- resources/knowledge/guidance.json docs/advisories.md tools/catalogue/review.json
```

1. Review new records and conflicts in `tools/catalogue/review.json`. The tool suggests existing control templates by CWE where available. New records stay outside the active catalogue until a maintainer reviews the primary notice and maps it. A withdrawn notice is excluded from the proposed snapshot. A missing mapped publication without a withdrawal fails the refresh. Check the upstream status before changing a mapping.
2. Edit [mappings.json](../tools/catalogue/mappings.json) to approve a checklist. Keep the original key stable, list verified GHSA IDs and the exact watched packages, select a [template](../tools/catalogue/templates.json), and write a short verification focus and specific test question. Keep package order stable. Include no ranges, severity ratings or independent fix recommendations.
3. Run the refresh and tests again. Inspect all proposed additions and removals. Merge through normal review and ship the approved snapshot through a package release. No user application participates in the refresh.

## Optional distribution

Teams can distribute a complete replacement JSON catalogue through a local artifact or a configured HTTPS feed. There is no default remote service. Keep a copy of the bundled structure, use a higher three-part version and retain stable IDs. Keep the upstream publication metadata and verification mapping for every checklist. The offline validator checks the source structure and allowlist. The signer remains responsible for verifying the data against the upstream records. Changed controls and advisory definitions require fresh evidence.

On a controlled signing host use an Ed25519 key from your organisation's signing system. Give the helper the base64-encoded 64-byte Sodium secret over standard input. Never store the private key with the application.

```bash
php tools/sign-guidance.php guidance.json < /secure/signing-key.b64 > signed.json
```

Set `assessment.public_key` to the independently verified base64-encoded 32-byte public key. The envelope contains a base64 payload and detached signature over its exact bytes. The application verifies the signature and validates the payload structure. It never evaluates guidance as PHP.

```bash
php artisan owasp:update --file=signed.json --check
php artisan owasp:update --file=signed.json
php artisan owasp:update --rollback
```

Check mode lists changed IDs without writing. Inspect the actual content before approval. For remote use configure `assessment.knowledge_source` with an HTTPS URL and run `owasp:update --check` then `owasp:update`. Prefer an immutable artifact so both commands see the same bytes. Redirects are disabled. The envelope limit is 4 MiB. Installation is locked and stores a single previous version. Rollback preserves the highest accepted version to prevent replay. Publish a higher version for subsequent installations. The active catalogue is shared by all profiles using the assessment directory. Retain the verification key while signed versions remain active.
