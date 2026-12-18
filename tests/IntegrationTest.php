<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Checks\Ecosystem;
use Dgtlss\OWASPAdvisor\Data\AuditResult;
use Dgtlss\OWASPAdvisor\OWASPAdvisorServiceProvider;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Gate;

final class IntegrationTest extends TestCase
{
    public function test_installed_package_probes(): void
    {
        $this->app->instance(Ecosystem::class, new Ecosystem(fn (string $package) => true));
        config([
            'app.debug' => true,
            'sanctum.expiration' => null,
            'auth.guards' => [],
            'fortify.features' => [],
            'telescope.enabled' => true,
            'debugbar.enabled' => true,
            'permission.register_permission_check_method' => false,
        ]);
        for ($id = 101; $id <= 111; $id++) {
            $this->check('OA-0'.$id, 'warning');
        }
        config([
            'sanctum.expiration' => 60,
            'auth.guards.api.driver' => 'passport',
            'fortify.features' => ['two-factor-authentication'],
            'fortify.limiters.login' => 'login',
            'telescope.enabled' => false,
            'debugbar.enabled' => false,
            'livewire.temporary_file_upload.rules' => ['file'],
            'livewire.temporary_file_upload.middleware' => 'throttle:10,1',
            'permission.register_permission_check_method' => true,
        ]);
        Gate::define('viewHorizon', fn () => false);
        Gate::define('viewPulse', fn () => false);
        foreach ([101, 102, 103, 104, 105, 106, 107, 109, 110, 111] as $id) {
            $this->check('OA-0'.$id, 'pass');
        }
    }

    public function test_no_secret_echo_and_configuration_flags(): void
    {
        config(['app.key' => 'sensitive-key-material', 'owaspadvisor.rules.OA-0011' => false]);
        $this->check('OA-0011', 'skipped');
        $this->assertSame(0, Artisan::call('owasp:audit --format=json'));
        $output = Artisan::output();
        $this->assertStringNotContainsString('sensitive-key-material', $output);
        $this->assertCount(10, json_decode($output, true)['categories']);
        $this->assertContains($this->findingFor('OA-0094')['status'], ['warning', 'pass']);
    }

    public function test_incomplete_comparison_does_not_claim_resolution(): void
    {
        $this->assertSame(0, Artisan::call('owasp:audit --only=OA-0021 --save'));
        config(['owaspadvisor.rules.OA-0021' => false]);
        $this->assertSame(0, Artisan::call('owasp:audit --only=OA-0021 --format=json'));
        $report = json_decode(Artisan::output(), true);
        $this->assertNull($report['score']);
        $this->assertEmpty($report['comparison']['resolved']);
        $this->assertCount(1, $report['comparison']['unverified']);
    }

    public function test_invalid_baseline_and_error_exit(): void
    {
        File::put(config('owaspadvisor.baseline'), '{"schema":2,"issues":["bad"]}');
        $this->assertSame(2, Artisan::call('owasp:audit --new-only'));
        File::delete(config('owaspadvisor.baseline'));
        File::put(base_path('app/invalid.php'), '<?php + ;');
        $this->assertSame(2, Artisan::call('owasp:audit --only=OA-0051 --format=json'));
        $this->assertSame(1, json_decode(Artisan::output(), true)['counts']['error']);
    }

    public function test_legacy_switches_do_not_enable_network_io(): void
    {
        config(['owaspadvisor' => [
            'checks' => ['supply_chain' => ['check_composer_audit' => true], 'injection' => ['scan_directories' => ['domain']]],
            'reporting' => ['notify_on_high_risk' => true],
        ]]);
        (new OWASPAdvisorServiceProvider($this->app))->register();
        $this->assertFalse(config('owaspadvisor.reporting.notify_on_high_risk'));
        $this->assertFalse(config('owaspadvisor.checks.supply_chain.check_composer_audit'));
        $this->assertSame(['domain'], config('owaspadvisor.checks.injection.scan_directories'));
        $this->assertSame(60, config('owaspadvisor.checks.authentication.reset_timeout'));
    }

    public function test_critical_cap_and_suppressed_score(): void
    {
        config(['owaspadvisor.ignore' => [['rule' => 'OA-0021', 'reason' => 'Temporary', 'expires' => '2099-12-31']]]);
        $this->assertSame(0, $this->advisor->runSecurityAudit(['OA-0021'])['score']);
        $rows = [];
        for ($i = 0; $i < 20; $i++) {
            $rows[] = ['status' => $i ? 'pass' : 'fail', 'severity' => 'critical', 'category' => 'A02', 'id' => 'TEST-'.$i, 'fingerprint' => 'test-'.$i];
        }
        $report = (new AuditResult($rows, [], [], 'test', false))->report();
        $this->assertSame(59, $report['score']);
        $this->assertSame('F', $report['grade']);
    }
}
