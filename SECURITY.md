# Security reporting

For a suspected issue in OWASP Advisor, contact the maintainer privately using the author email in composer.json. Include the affected package, PHP and Laravel versions, impact, and a minimal sanitised test case. Omit credentials, real application data, private audit reports and environment files.

For a finding in an application under review, contact that application's owner using its disclosure process. Treat reports, configuration backups, CI artifacts and webhook URLs as sensitive. The package operates on trusted application code and configuration. Use an isolated build environment for contributions from untrusted sources.

Warden imports and JUnit evidence must come from a trusted build of the same application. Do not expose developer snapshots, test names, Warden metadata, review notes or environment backups to unauthorised users. Client reports include owners and action guidance. Check their content before distribution. Keep catalogue signing keys outside Laravel and pin the verification key using a separate trusted channel.
