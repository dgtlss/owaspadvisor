<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Knowledge;
use Symfony\Component\Console\Output\OutputInterface;

final class UpdateCommand extends AssessmentCommand
{
    protected $signature = 'owasp:update {--file=} {--check} {--rollback}';

    protected $description = 'Inspect or install signed guidance, or restore the previous catalogue';

    protected function executeReview(): int
    {
        if ($this->option('rollback') && ($this->option('file') || $this->option('check'))) {
            return 2;
        }
        $this->output->writeln(app(Knowledge::class)->update($this->option('file'), $this->option('check'), $this->option('rollback')), OutputInterface::OUTPUT_RAW);

        return 0;
    }
}
