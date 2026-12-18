<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;

abstract class AssessmentCommand extends Command
{
    abstract protected function executeReview(): int;

    final public function handle(): int
    {
        $original = config('owaspadvisor.profile');
        try {
            if ($this->input->hasOption('profile') && $this->input->getOption('profile') !== null) {
                config(['owaspadvisor.profile' => $this->input->getOption('profile')]);
            }

            return $this->executeReview();
        } catch (\Throwable $e) {
            $this->output->getErrorStyle()->writeln(get_class($e) === \RuntimeException::class && $e->getMessage() !== '' ? $e->getMessage() : 'Assessment failed. Check inputs, evidence files and configuration.', OutputInterface::OUTPUT_RAW);

            return 2;
        } finally {
            config(['owaspadvisor.profile' => $original]);
        }
    }

    protected function emit(array $result, array $lines): int
    {
        $this->output->writeln($this->input->getOption('json') ? json_encode($result, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT) : implode("\n", $lines), OutputInterface::OUTPUT_RAW);

        return 0;
    }

    protected function level(): int
    {
        $level = (string) ($this->input->getOption('level') ?? config('owaspadvisor.assessment.level'));
        if (! in_array($level, ['1', '2', '3'], true)) {
            throw new \RuntimeException('Select ASVS level 1, 2 or 3.');
        }

        return (int) $level;
    }
}
