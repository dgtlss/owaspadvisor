<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Data\AuditResult;
use Dgtlss\OWASPAdvisor\OWASPAdvisorServiceProvider;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;

final class IntegrationTest extends TestCase
{
    public function test_incomplete_comparison_does_not_claim_resolution(): void
    {
        $this->assertSame(0, Artisan::call('owasp:audit --only=OA-0043 --save'));
        config(['owaspadvisor.rules.OA-0043' => false]);
        $this->assertSame(0, Artisan::call('owasp:audit --only=OA-0043 --format=json'));
        $report = json_decode(Artisan::output(), true);
        $this->assertNull($report['score']);
        $this->assertEmpty($report['comparison']['resolved']);
        $this->assertCount(1, $report['comparison']['unverified']);
    }

    public function test_invalid_baseline_and_error_exit(): void
    {
        File::put(config('owaspadvisor.baseline'), '{"schema":2,"issues":["bad"]}');
        $this->assertSame(2, Artisan::call('owasp:audit --new-only'));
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
        $this->assertSame(120, config('owaspadvisor.checks.authentication.session_timeout'));
    }

    public function test_critical_cap_and_suppressed_score(): void
    {
        config(['owaspadvisor.ignore' => [['rule' => 'OA-0043', 'reason' => 'Temporary', 'expires' => '2099-12-31']]]);
        $this->assertSame(0, $this->advisor->runSecurityAudit(['OA-0043'])['score']);
        $rows = [];
        for ($i = 0; $i < 20; $i++) {
            $rows[] = [
                'status' => $i ? 'pass' : 'fail',
                'severity' => 'critical',
                'category' => 'A02',
                'id' => 'TEST-'.$i,
                'fingerprint' => 'test-'.$i,
            ];
        }
        $report = (new AuditResult($rows, [], [], 'test', false))->report();
        $this->assertSame(59, $report['score']);
        $this->assertSame('F', $report['grade']);
    }
}
