<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;
use Dgtlss\OWASPAdvisor\Assessment\Evidence;
use Dgtlss\OWASPAdvisor\Assessment\Knowledge;

final class CoverageCommand extends AssessmentCommand
{
    protected $signature = 'owasp:coverage {--junit= : PHPUnit or Pest JUnit XML} {--level=} {--profile=} {--json}';

    protected $description = 'Import mapped test outcomes and show regression evidence';

    protected function executeReview(): int
    {
        $assessment = app(Assessment::class);
        $level = $this->level();
        if ($file = $this->option('junit')) {
            app(Evidence::class)->import($file, $assessment->definitions(app(Knowledge::class)->active()));
        }
        $data = $assessment->build($level);
        $lines = ['Current passing test evidence by group'];
        foreach ($data['coverage'] as $name => $summary) {
            $passed = $summary['tests']['passed'] ?? 0;
            $lines[] = sprintf('%s   %d/%d   %.1f%%', $name, $passed, $summary['total'], 100 * $passed / $summary['total']);
        }
        $tests = array_map(fn ($r) => $r['test'], $data['controls'] + $data['asvs']);
        foreach ($tests as $id => $state) {
            if (! in_array($state, ['unmapped', 'passed'], true)) {
                $lines[] = "$id   $state";
            }
        }

        return $this->emit(['groups' => $data['coverage'], 'tests' => $tests, 'run' => $data['test_run']], $lines);
    }
}
