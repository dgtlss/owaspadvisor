<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Illuminate\Support\Facades\File;

final class Benchmark extends TestCase
{
    public function test_index(): void
    {
        $fixture = file_get_contents(__DIR__.'/Fixtures/app/review.stub');
        for ($i = 0; $i < 500; $i++) {
            File::put(base_path("app/Fixture$i.php"), $fixture);
        }
        $start = hrtime(true);
        $report = $this->advisor->runSecurityAudit(['OA-0051', 'OA-0014', 'OA-0093', 'OA-0100', 'OA-0120', 'OA-0121', 'OA-0122', 'OA-0044']);
        $this->assertSame(4000, $report['counts']['warning']);
        printf("500 files, 8 rules, %.1f ms, %.1f MiB peak\n", (hrtime(true) - $start) / 1e6, memory_get_peak_usage(true) / 1048576);
    }
}
