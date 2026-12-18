# Contributing

Use PHP 8.2+ for Laravel 12 or PHP 8.3+ for Laravel 13. Install Composer, Sodium, SimpleXML and the PHP extensions required by Laravel and PHPUnit.

```bash
composer install
composer test
composer analyse
composer lint
composer benchmark
composer rules
vendor/bin/testbench owasp:explain
```

To try the branch in a disposable Laravel app, run the following from that application's root, substituting the absolute package checkout path.

```bash
composer config repositories.advisor path /path/to/owaspadvisor
composer require --dev 'dgtlss/owaspadvisor:@dev'
php artisan owasp:doctor
php artisan owasp:audit --format=html --save
```

The package workflow covers Laravel 12 and 13. To select one locally use `composer update --with 'laravel/framework:^12.0' -W` or the equivalent for Laravel 13. Run `vendor/bin/pint src config tests` to format changes. The benchmark assembles twenty full level 3 SaaS assessments and verifies the requirement count. Compare repeated runs on the same machine.

For new policies use a permanent, unique ID, concise risk explanation and actionable remediation. Include a positive case, counterexample and evidence limitations. Test unavailable data, disabled checks and output redaction. Never include application secrets in fixtures. Regenerate the catalogue with `composer rules`. Explain breaking changes in the upgrade guide and changelog. Follow [the security policy](SECURITY.md) for confidential reports.

For new advisory entries, follow the [catalogue maintenance guide](docs/knowledge.md#maintaining-the-advisory-catalogue). Commit the regenerated package index alongside the source data.
