<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Auth\Events\Failed;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Encryption\Encrypter;
use Illuminate\Http\Middleware\TrustHosts;
use Illuminate\Support\Facades\File;

final class Configuration implements SecurityCheckService
{
    public function rules(): iterable
    {
        $prod = fn () => app()->environment('production');
        $skip = fn () => new Finding(Status::Skipped, 'Production only.');
        yield new Rule(
            'OA-0021',
            'A02',
            S::Critical,
            'Production debug mode',
            'Debug responses can reveal private application data.',
            'Set APP_DEBUG=false and rebuild cached configuration.',
            fn () => $prod() ? config('app.debug') === false : $skip(),
            'config/app.php',
            'configuration',
            'check_debug_mode'
        );
        yield new Rule(
            'OA-0022',
            'A02',
            S::Medium,
            'Response header policy',
            'Browsers may lack the intended response protections.',
            'Capture response headers in a test and compare with the deployment policy.',
            function () {
                $headers = array_change_key_case(config('owaspadvisor.observed_headers', []));
                if (! $headers) {
                    return null;
                }
                $issues = [];
                foreach (config('owaspadvisor.checks.headers.recommended') as $key => $value) {
                    $actual = $headers[strtolower($key)] ?? null;
                    if (! $actual || ($value !== null && $actual !== $value)) {
                        $issues[] = Finding::review("Check header $key", subject: $key);
                    }
                }

                return $issues;
            },
            null,
            'responses',
            'check_headers'
        );
        yield new Rule(
            'OA-0023',
            'A02',
            S::Medium,
            'Config cache freshness',
            'The deployed configuration may be stale.',
            'Rebuild the configuration cache after deployment.',
            function () {
                if (! app()->configurationIsCached()) {
                    return new Finding(Status::Skipped, 'No cached configuration.');
                }
                $cache = filemtime(app()->getCachedConfigPath());
                foreach ([...File::files(config_path()), app()->environmentFilePath()] as $file) {
                    if (is_file($file) && filemtime($file) > $cache) {
                        return Finding::review('A configuration input is newer than the cache.');
                    }
                }

                return true;
            }
        );
        yield new Rule(
            'OA-0024',
            'A02',
            S::Medium,
            'Default disk visibility',
            'Default writes may be public.',
            'Use a private default disk for confidential files.',
            function () {
                $visibility = config('filesystems.disks.'.config('filesystems.default').'.visibility');

                return $visibility === null ? null : ($visibility === 'private' ? true : Finding::review('Confirm public writes are intentional.'));
            },
            'config/filesystems.php',
            'filesystem'
        );
        yield new Rule(
            'OA-0025',
            'A02',
            S::Medium,
            'Trusted proxy policy',
            'Unrestricted proxies require network isolation.',
            'Review trusted proxy ranges and network boundaries.',
            function () {
                $v = config('trustedproxy.proxies') ?? config('trustedproxy.trusted_proxies');

                return $v === null ? null : (array_intersect((array) $v, ['*', '**', '0.0.0.0/0', '::/0']) ? Finding::review('Broad proxy trust.') : true);
            },
            null,
            'requests'
        );
        yield new Rule(
            'OA-0026',
            'A02',
            S::Medium,
            'Host restrictions',
            'Unexpected hostnames can affect generated URLs.',
            'Verify host validation at the server or in TrustHosts.',
            function () {
                $kernel = app(Kernel::class);

                return $kernel->hasMiddleware(TrustHosts::class) ? true : null;
            },
            null,
            'requests'
        );
        yield new Rule(
            'OA-0041',
            'A04',
            S::Critical,
            'Application key and cipher',
            'Invalid key material breaks encryption.',
            'Provision a valid key matching the allowed cipher. Plan rotation before changing existing keys.',
            function () {
                $key = (string) config('app.key');
                if (str_starts_with($key, 'base64:')) {
                    $key = base64_decode(substr($key, 7), true);
                }
                $cipher = strtolower((string) config('app.cipher'));

                return $key !== false && strlen($key) * 8 >= config('owaspadvisor.checks.cryptography.minimum_key_length') && in_array($cipher, array_map('strtolower', config('owaspadvisor.checks.cryptography.allowed_algorithms')), true) && Encrypter::supported($key, $cipher);
            },
            'config/app.php',
            'encryption'
        );
        yield new Rule(
            'OA-0042',
            'A04',
            S::High,
            'Production URL scheme',
            'Generated links may use plain HTTP.',
            'Configure APP_URL with HTTPS and verify TLS termination.',
            fn () => $prod() ? parse_url((string) config('app.url'), PHP_URL_SCHEME) === 'https' : $skip(),
            'config/app.php',
            'urls'
        );
        yield new Rule(
            'OA-0043',
            'A04',
            S::High,
            'Password hashing policy',
            'A low work factor reduces password protection.',
            'Use bcrypt with at least 10 rounds or Argon with at least 19 MiB and two iterations. Benchmark on deployment hardware.',
            fn () => match (config('hashing.driver')) {
                'bcrypt' => config('hashing.bcrypt.rounds') >= 10,
                'argon','argon2id' => config('hashing.argon.memory') >= 19456 && config('hashing.argon.time') >= 2,
                default => null
            },
            'config/hashing.php',
            'hashing'
        );
        yield new Rule(
            'OA-0061',
            'A06',
            S::Low,
            'Threat model documentation',
            'Design assumptions may be undocumented.',
            'Document trust boundaries and review them during design changes.',
            fn () => is_file(base_path('docs/threat-model.md')) ? true : Finding::review('No docs/threat-model.md found. Check external documentation.'),
            'docs/threat-model.md'
        );
        yield new Rule(
            'OA-0071',
            'A07',
            S::High,
            'Production session cookies',
            'Session cookies may lack transport or script restrictions.',
            'Enable secure and HTTP-only cookies. Set a SameSite policy appropriate to your application.',
            fn () => $prod() ? (config('session.secure') === true && config('session.http_only') === true && in_array(strtolower((string) config('session.same_site')), ['lax', 'strict', 'none'], true)) : $skip(),
            'config/session.php',
            'session'
        );
        yield new Rule(
            'OA-0072',
            'A07',
            S::Medium,
            'Session lifetime',
            'Long idle sessions prolong access.',
            'Set SESSION_LIFETIME within the configured limit.',
            fn () => config('session.lifetime') > 0 && config('session.lifetime') <= config('owaspadvisor.checks.authentication.session_timeout'),
            'config/session.php',
            'session'
        );
        yield new Rule(
            'OA-0073',
            'A07',
            S::Medium,
            'Reset link lifetime',
            'Long-lived reset links extend exposure.',
            'Set each password broker expire value within the configured limit.',
            function () {
                $brokers = config('auth.passwords', []);
                if (! $brokers) {
                    return null;
                }
                $issues = [];
                foreach ($brokers as $name => $broker) {
                    if (($broker['expire'] ?? 0) <= 0 || $broker['expire'] > config('owaspadvisor.checks.authentication.reset_timeout')) {
                        $issues[] = new Finding(Status::Fail, "Review broker $name", subject: $name);
                    }
                }

                return $issues;
            },
            'config/auth.php',
            'passwords'
        );
        yield new Rule(
            'OA-0091',
            'A09',
            S::Medium,
            'Daily log retention',
            'Short retention may hinder incident review.',
            'Adjust daily log retention or confirm external archival.',
            function () {
                $days = config('logging.channels.daily.days');

                return $days === null ? null : ($days == 0 || $days >= config('owaspadvisor.checks.logging.log_retention_days'));
            },
            'config/logging.php',
            'logging'
        );
        yield new Rule(
            'OA-0094',
            'A09',
            S::Low,
            'Security event listeners',
            'Failed sign-ins may be hard to investigate.',
            'Confirm failed sign-ins reach an audit log or external monitoring.',
            fn () => app('events')->hasListeners(Failed::class) ? true : Finding::review('No Failed event listener was observed. Review alternate logging.'),
            null,
            'events',
            'check_security_events'
        );
        yield new Rule(
            'OA-0092',
            'A09',
            S::Medium,
            'Alert delivery evidence',
            'Configured channels alone cannot establish delivery.',
            'Run a delivery test in your monitoring system and review escalation procedures.',
            fn () => new Finding(Status::Unknown, 'External delivery requires verification.'),
            null,
            'notifications',
            'check_alerting'
        );
    }
}
