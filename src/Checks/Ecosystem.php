<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Composer\InstalledVersions;
use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\Rules\Password;

final class Ecosystem implements SecurityCheckService
{
    public function __construct(private ?\Closure $installed = null) {}

    public function rules(): iterable
    {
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
        foreach ([
            [
                'OA-0101',
                'laravel/sanctum',
                'Review token expiration and stateful domains.',
                fn () => config('sanctum.expiration') > 0,
            ],
            [
                'OA-0102',
                'laravel/passport',
                'Check the Passport guard and review token lifetimes and enabled grants.',
                fn () => in_array('passport', array_column(config('auth.guards', []), 'driver'), true),
            ],
            [
                'OA-0103',
                'laravel/fortify',
                'Review login throttling and two-factor enrolment.',
                fn () => config('fortify.limiters.login') && in_array('two-factor-authentication', config('fortify.features', []), true),
            ],
            [
                'OA-0104',
                'laravel/telescope',
                'Disable Telescope or review the viewTelescope gate.',
                fn () => config('telescope.enabled') === false || Gate::has('viewTelescope'),
            ],
            ['OA-0105', 'laravel/horizon', 'Review the viewHorizon gate.', fn () => Gate::has('viewHorizon')],
            ['OA-0106', 'laravel/pulse', 'Review the viewPulse gate.', fn () => Gate::has('viewPulse')],
            [
                'OA-0107',
                'barryvdh/laravel-debugbar',
                'Disable Debugbar in production.',
                fn () => config('debugbar.enabled') === false || (config('debugbar.enabled') === null && ! config('app.debug')),
            ],
            [
                'OA-0108',
                'filament/filament',
                'Verify canAccessPanel for every panel.',
                function () {
                    $model = config('auth.providers.users.model');

                    return $model ? is_a($model, 'Filament\\Models\\Contracts\\FilamentUser', true) : null;
                },
            ],
            [
                'OA-0109',
                'livewire/livewire',
                'Review temporary upload validation and throttling.',
                fn () => config('livewire.temporary_file_upload.rules') && config('livewire.temporary_file_upload.middleware'),
            ],
            [
                'OA-0110',
                'spatie/laravel-permission',
                'Check gate registration or equivalent policy integration.',
                fn () => config('permission.register_permission_check_method'),
            ],
            [
                'OA-0111',
                'fruitcake/laravel-debugbar',
                'Disable Debugbar in production.',
                fn () => config('debugbar.enabled') === false || (config('debugbar.enabled') === null && ! config('app.debug')),
            ],
        ] as [$id,$package,$fix,$probe]) {
            yield new Rule(
                $id,
                in_array($id, ['OA-0101', 'OA-0102', 'OA-0103']) ? 'A07' : 'A01',
                S::Medium,
                $package.' configuration',
                'Package defaults and custom controls require review.',
                $fix,
                function () use ($package, $probe) {
                    if (! ($this->installed ?? InstalledVersions::isInstalled(...))($package) || ! app()->environment('production')) {
                        return new Finding(Status::Skipped, 'Requires the installed package in production.');
                    }

                    return $probe() ?: Finding::review('Verify application-specific controls and defaults.');
                }
            );
        }
    }
}
