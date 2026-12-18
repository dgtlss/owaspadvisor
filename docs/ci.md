# CI integration

Install the package in the target Laravel application. Use the same route profile, environment and baseline between builds. Keep production secrets out of untrusted pull requests. Configure a disposable application key for CI. Avoid publishing private reports to public logs.

## GitHub Actions

The composite action in [action.yml](../action.yml) runs the installed Artisan command from the application directory. After publishing v2, pin the action to a reviewed commit SHA. Replace the placeholder below. The workflow creates annotations and writes `owaspadvisor.sarif` for a separate code scanning upload if desired.

```yaml
name: Security review
on: [pull_request]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
      - run: |
          cp .env.example .env
          composer install --no-interaction --prefer-dist
          php artisan key:generate
      - uses: dgtlss/owaspadvisor@REVIEWED_COMMIT_SHA
        with:
          fail-on: high
          min-score: '80'
          new-only: 'true'
```

Remove the new-only input until a reviewed baseline exists. Optional inputs include `only` and `working-directory`. To run directly without the composite action, use `php artisan owasp:audit --ci --github --format=sarif > owaspadvisor.sarif`. Annotations go to stderr.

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
