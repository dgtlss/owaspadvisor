<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;
use Dgtlss\OWASPAdvisor\Assessment\Evidence;
use Dgtlss\OWASPAdvisor\Assessment\Knowledge;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;

final class EvidenceTest extends TestCase
{
    public function test_maturity_requires_current_evidence_and_counts_each_control_once(): void
    {
        $assessment = app(Assessment::class);
        $evidence = app(Evidence::class);
        $rows = $assessment->definitions(app(Knowledge::class)->active());
        $ids = array_keys($assessment->build()['controls']);
        $this->assertSame(1, $assessment->build()['maturity']['level']);
        foreach ($ids as $id) {
            $evidence->record($id, $rows[$id], 'verified', 'Reviewer', 'record', 30, null);
        }
        $this->assertSame(3, $assessment->build()['maturity']['level']);
        $file = base_path('run.xml');
        $map = [];
        $xml = '';
        foreach ($ids as $id) {
            $map[$id] = ["Suite::$id"];
            $xml .= '<testcase class="Suite" name="'.$id.'" assertions="1"/>';
        }
        File::put($file, "<testsuite>$xml</testsuite>");
        config(['owaspadvisor.assessment.tests' => $map]);
        $evidence->import($file, $rows);
        $this->assertSame(5, $assessment->build()['maturity']['level']);
        $evidence->record('EVENT-1', $rows['EVENT-1'], 'failed', 'Reviewer', 'record', 30, null);
        $this->assertSame(2, $assessment->build()['maturity']['level']);
    }

    public function test_stale_duplicate_and_unmapped_test_results_cannot_verify(): void
    {
        $assessment = app(Assessment::class);
        config(['owaspadvisor.assessment.tests' => ['AUTH-1' => ['Suite::test'], 'DATA-1' => ['Suite::data']]]);
        $file = base_path('run.xml');
        File::put($file, '<testsuite><testcase class="Suite" name="test"/><testcase class="Suite" name="test"/><testcase class="Suite" name="data"/></testsuite>');
        $this->assertSame(0, Artisan::call('owasp:coverage --junit='.$file));
        $this->assertSame('incomplete', $assessment->build()['controls']['AUTH-1']['test']);
        touch($file, time() - 90000);
        clearstatcache();
        $this->assertSame(0, Artisan::call('owasp:coverage --junit='.$file));
        $this->assertSame('stale', $assessment->build()['controls']['DATA-1']['test']);
        $this->assertSame('awaiting', $assessment->build()['controls']['DATA-1']['status']);
    }

    public function test_invalid_profile_and_missing_warden_fail_cleanly(): void
    {
        $this->assertSame(2, Artisan::call('owasp:audit --warden=unavailable.json'));
        $this->assertSame(2, Artisan::call('owasp:review --profile=nonexistent --list'));
        $this->assertSame('web', config('owaspadvisor.profile'));
        $this->assertSame(0, Artisan::call('owasp:review --profile=saas --area=tenancy --list'));
        $this->assertStringContainsString('TENANT-8', Artisan::output());
        $this->assertSame(2, Artisan::call('owasp:update --file=https://example.org'));
    }

    public function test_available_local_checks_still_work_without_a_scanner(): void
    {
        config(['owaspadvisor.observed_headers' => ['X-Content-Type-Options' => 'nosniff'], 'trustedproxy.proxies' => '*', 'session.lifetime' => 180, 'logging.channels.daily.days' => 14]);
        foreach (['OA-0022' => 'warning', 'OA-0023' => 'skipped', 'OA-0025' => 'warning', 'OA-0026' => 'unknown', 'OA-0061' => 'warning', 'OA-0072' => 'fail', 'OA-0091' => 'fail', 'OA-0092' => 'unknown'] as $id => $status) {
            $this->check($id, $status);
        }
        $this->assertContains($this->findingFor('OA-0076')['status'], ['warning', 'unknown']);
        $this->assertContains($this->findingFor('OA-0094')['status'], ['warning', 'pass']);
        foreach (['OA-0031', 'OA-0051', 'OA-0021', 'OA-0011', 'OA-0041'] as $id) {
            $this->assertArrayNotHasKey($id, $this->advisor->rules());
        }
    }
}
