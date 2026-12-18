<?php

namespace Dgtlss\OWASPAdvisor\Tests\Unit;

use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity;
use Dgtlss\OWASPAdvisor\Tests\TestCase;

final class PolicyTest extends TestCase
{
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
        $r = $this->advisor->runSecurityAudit(['TEAM-1', 'TEAM-2', 'OA-0043']);
        $this->assertSame('F', $r['grade']);
        $this->assertSame(1, $r['counts']['error']);
        $this->assertSame(2, $r['coverage']['evaluated']);
        $this->assertStringNotContainsString('private_exception_text', json_encode($r));
    }
}
