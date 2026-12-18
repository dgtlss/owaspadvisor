<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;

final class Benchmark extends TestCase
{
    public function test_assessment(): void
    {
        config(['owaspadvisor.profile' => 'saas']);
        $start = hrtime(true);
        for ($i = 0; $i < 20; $i++) {
            $report = app(Assessment::class)->build(3);
            $this->assertCount(345, $report['asvs']);
        }
        printf("20 full ASVS and SaaS assessments, %.1f ms, %.1f MiB peak\n", (hrtime(true) - $start) / 1e6, memory_get_peak_usage(true) / 1048576);
    }
}
