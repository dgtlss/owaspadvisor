# Maintaining guidance

The package works without a server or network. The versioned [guidance catalogue](../resources/knowledge/guidance.json) contains application questions and advisory checklists. The ASVS dataset ships separately and is updated only with reviewed package releases.

## Maintaining the advisory catalogue

The [package index](advisories.md) lists the vendor or GitHub source for each entry. The bundled selection uses [Packagist advisory metadata](https://packagist.org/apidoc#list-security-advisories), [GitHub reviewed records](https://github.com/advisories) and maintainer notices. It is a curated snapshot, with no automatic refresh or completeness guarantee.

1. Check the maintainer notice, affected package names and identifiers. Reconcile conflicting references by subject and check for withdrawals or duplicates. Keep the existing canonical CVE or GHSA when adding aliases.
2. Write a short title, an OWASP review category, original remediation guidance and a specific regression question. Include rollout (`PATCH`) and follow-up (`REVIEW`) questions. Keep affected ranges, scoring and dependency discovery in Warden.
3. Add shared identifiers to `aliases`. Map each known PKSA ID to its specific Composer package in `packagist`. A shared notice has one checklist and may have several package mappings. Additional Packagist IDs for an existing package preserve prior evidence. A change to the set of covered packages requires review.
4. Increment the guidance version, update the catalogue integrity assertions, run `composer rules` to regenerate the index and run `composer test`. The same identifier checks apply to bundled and signed guidance.

## Optional distribution

Teams can distribute a complete replacement JSON catalogue through a local artifact or a configured HTTPS feed. There is no default remote service. Keep a copy of the bundled structure, use a higher three-part version and retain stable IDs. Review each change against vendor guidance and add a source URL. Changed controls and advisory definitions require fresh evidence.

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
