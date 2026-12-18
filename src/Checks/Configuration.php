<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Auth\Events\Failed;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Middleware\TrustHosts;
use Illuminate\Support\Facades\File;
use Illuminate\Validation\Rules\Password;

final class Configuration implements SecurityCheckService
{
    public function rules(): iterable
    {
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
        yield new Rule(
            'OA-0076',
            'A07',
            S::Medium,
            'Default password rule',
            'The default validation policy may fall below project requirements.',
            'Set Password::defaults and apply it to password changes.',
            function () {
                $rule = Password::defaults();
                if (! in_array('appliedRules', get_class_methods($rule), true)) {
                    return null;
                }
                $r = $rule->appliedRules();
                $p = config('owaspadvisor.checks.authentication.password_requirements');

                return $r['min'] >= $p['min_length'] && (! $p['require_numbers'] || $r['numbers']) && (! $p['require_symbols'] || $r['symbols']) && (! $p['require_mixed_case'] || $r['mixedCase']) ? true : Finding::review('Review Password::defaults and any form-specific policies.');
            },
            null,
            'validation'
        );
    }
}
