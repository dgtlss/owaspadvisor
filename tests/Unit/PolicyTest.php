<?php

namespace Dgtlss\OWASPAdvisor\Tests\Unit;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity;
use Dgtlss\OWASPAdvisor\Tests\TestCase;
use Illuminate\Support\Facades\File;

final class PolicyTest extends TestCase
{
    public function test_source_evidence_and_fingerprint(): void
    {
        $php = file_get_contents(__DIR__.'/../Fixtures/app/review.stub');
        File::put(base_path('app/review.php'), $php);
        File::put(base_path('app/review.blade.php'), '<form method="post">{!! $markup !!}</form>');
        $ids = [
            'OA-0051',
            'OA-0052',
            'OA-0053',
            'OA-0014',
            'OA-0093',
            'OA-0100',
            'OA-0120',
            'OA-0121',
            'OA-0122',
            'OA-0044',
        ];
        $rows = $this->advisor->runSecurityAudit($ids)['findings'];
        $this->assertCount(count($ids), $rows);
        foreach ($rows as $row) {
            $this->assertSame('warning', $row['status'], $row['id'].' '.$row['message']);
            $this->assertGreaterThan(0, $row['line']);
        }
        $raw = $this->findingFor('OA-0051');
        $this->assertSame(3, $raw['line']);
        File::put(base_path('app/review.php'), "\n".$php);
        $this->assertSame($raw['fingerprint'], $this->findingFor('OA-0051')['fingerprint']);
        File::put(base_path('app/review.php'), '<?php 42 + ;');
        $this->check('OA-0051', 'error');
    }

    public function test_configuration_and_design(): void
    {
        config([
            'owaspadvisor.observed_headers' => ['X-Content-Type-Options' => 'nosniff'],
            'trustedproxy.proxies' => '*',
            'session.lifetime' => 180,
            'auth.passwords' => ['users' => ['expire' => 90]],
            'logging.channels.daily.days' => 14,
            'filesystems.default' => 'public',
            'filesystems.disks.public.visibility' => 'public',
        ]);
        foreach ([
            'OA-0021' => 'fail',
            'OA-0022' => 'warning',
            'OA-0023' => 'skipped',
            'OA-0024' => 'warning',
            'OA-0025' => 'warning',
            'OA-0026' => 'unknown',
            'OA-0061' => 'warning',
            'OA-0072' => 'fail',
            'OA-0073' => 'fail',
            'OA-0091' => 'fail',
            'OA-0092' => 'unknown',
        ] as $id => $status) {
            $this->check($id, $status);
        }
        $this->assertContains($this->findingFor('OA-0076')['status'], ['warning', 'unknown']);
        config(['owaspadvisor.checks.configuration.check_debug_mode' => false]);
        $this->check('OA-0021', 'skipped');
    }

    public function test_dependencies_and_integrity(): void
    {
        File::put(base_path('composer.json'), '{"config":{"allow-plugins":true,"secure-http":false}}');
        $file = base_path('audit.json');
        File::put($file, '{"advisories":{"example/pkg":[{"advisoryId":"example"}]},"abandoned":{"example/old":null}}');
        config([
            'owaspadvisor.checks.supply_chain.check_composer_audit' => true,
            'owaspadvisor.composer_audit_file' => $file,
            'owaspadvisor.support_until.'.(int) app()->version() => '2000-01-01',
        ]);
        foreach ([
            'OA-0031' => 'fail',
            'OA-0032' => 'warning',
            'OA-0033' => 'fail',
            'OA-0035' => 'fail',
            'OA-0036' => 'fail',
            'OA-0081' => 'fail',
            'OA-0082' => 'unknown',
            'OA-0083' => 'warning',
        ] as $id => $status) {
            $this->check($id, $status);
        }
        File::put(base_path('composer.lock'), '{"packages-dev":[]}');
        $this->check('OA-0034', 'pass');
        File::put($file, '{}');
        $this->check('OA-0031', 'error');
    }

    public function test_optional_packages_are_skipped_when_absent(): void
    {
        for ($i = 101; $i <= 111; $i++) {
            $this->check('OA-0'.$i, 'skipped');
        }
    }

    public function test_custom_rules_score_and_error_isolation(): void
    {
        $service = new class implements SecurityCheckService
        {
            public function rules(): iterable
            {
                yield new Rule('TEAM-1', 'A02', Severity::Low, 'Team policy', 'Risk', 'Fix', fn () => true);
                yield new Rule(
                    'TEAM-2',
                    'A02',
                    Severity::Low,
                    'Unavailable',
                    'Risk',
                    'Fix',
                    fn () => throw new \RuntimeException('private_exception_text')
                );
            }
        };
        $this->advisor->register([$service::class]);
        $r = $this->advisor->runSecurityAudit(['TEAM-1', 'TEAM-2', 'OA-0021']);
        $this->assertSame('F', $r['grade']);
        $this->assertSame(1, $r['counts']['error']);
        $this->assertSame(2, $r['coverage']['evaluated']);
        $this->assertStringNotContainsString('private_exception_text', json_encode($r));
    }
}
