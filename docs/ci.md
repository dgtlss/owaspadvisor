# CI integration

Install the package in the target Laravel application. Use the same assessment profile, environment and baseline between builds. Keep production secrets out of untrusted pull requests. Configure a disposable application key for CI. Avoid publishing private reports to public logs.

The composite action checks only Advisor's local policies. Run Warden in its own step and keep its original status. Use an always-run reporting step to import the saved JSON into an assessment after a Warden failure. Keep the Warden output and assessment for the same revision. Do not substitute Advisor's exit code for Warden's decision.

```bash
php artisan owasp:coverage --junit=storage/test-results.xml
php artisan owasp:audit --warden=storage/warden.json --save --format=json > storage/assessment.json
php artisan owasp:report --audience=executive --save
```

Omit the first command without test mappings and omit the Warden option without an artifact. Persist the private assessment directory between runs if you need continuity.

## GitHub Actions

The composite action in [action.yml](../action.yml) runs the installed Artisan command from the application directory. The example uses the v2.0.0 release. For an immutable reference, replace the tag with the full commit SHA you reviewed. The workflow creates annotations and writes `owaspadvisor.sarif` for a separate code scanning upload if desired.

```yaml
name: Security review
on: [pull_request]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: shivammathur/setup-php@c91f2a269170e088f7ac26baf75b2ed61772ce8a # v2
        with:
          php-version: '8.4'
      - run: |
          cp .env.example .env
          composer install --no-interaction --prefer-dist
          php artisan key:generate
      - uses: dgtlss/owaspadvisor@v2.0.0
        with:
          fail-on: high
          min-score: '80'
```

Add `new-only: 'true'` after committing a reviewed baseline. Optional inputs include `only` and `working-directory`. To run directly without the composite action, use `php artisan owasp:audit --ci --github --format=sarif > owaspadvisor.sarif`. Annotations go to stderr.

## GitLab CI

Use a runner with the application's PHP version, required extensions and Composer available. Replace the setup commands with your existing application bootstrap where needed.

```yaml
owasp_review:
  stage: test
  script:
    - cp .env.example .env
    - composer install --prefer-dist --no-interaction
    - php artisan key:generate
    - php artisan owasp:audit --ci --format=junit > owasp.xml
  artifacts:
    when: always
    expire_in: 7 days
    reports:
      junit: owasp.xml
```

JUnit reports all warnings and failures as failed cases. The job exit code uses the configured severity and score gates.
