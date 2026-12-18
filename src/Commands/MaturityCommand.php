<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;

final class MaturityCommand extends AssessmentCommand
{
    protected $signature = 'owasp:maturity {--profile=} {--json}';

    protected $description = 'Show Advisor maturity based on current profile evidence';

    protected function executeReview(): int
    {
        $data = app(Assessment::class)->build();
        $m = $data['maturity'];

        return $this->emit($m, [
            'Advisor maturity '.$m['level'].' · '.$m['label'],
            "{$m['percent']}% of applicable profile controls verified.",
        ]);
    }
}
