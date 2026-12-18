<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;
use Dgtlss\OWASPAdvisor\Assessment\Evidence;
use Dgtlss\OWASPAdvisor\Assessment\Knowledge;

final class ReviewCommand extends AssessmentCommand
{
    protected $signature = 'owasp:review {id?} {--area=application} {--status=} {--owner=} {--evidence=} {--days=} {--due=} {--list} {--profile=} {--json}';

    protected $description = 'Record a time-limited assessment with supporting evidence';

    protected function executeReview(): int
    {
        $knowledge = app(Knowledge::class);
        $evidence = app(Evidence::class);
        $all = app(Assessment::class)->definitions($knowledge->active());
        $id = $this->argument('id');
        $rows = $id === null ? array_filter($all, fn ($row) => ($row['area'] ?? 'asvs') === $this->option('area')) : array_intersect_key($all, [$id => true]);
        if (! $rows) {
            throw new \RuntimeException('Unknown requirement or area for this profile.');
        }
        $interactive = $this->input->isInteractive() && ! $this->option('json');
        if (! $this->option('list') && ($interactive || $this->option('status') !== null)) {
            if (! $id && $this->option('status') !== null) {
                throw new \RuntimeException('Supply a single requirement ID.');
            }
            foreach ($rows as $key => $row) {
                $status = $this->option('status');
                if ($status === null) {
                    $status = $this->choice($key.' · '.$row['question'], [...Evidence::STATES, 'skip', 'finish'], 'skip');
                    if ($status === 'skip') {
                        continue;
                    }
                    if ($status === 'finish') {
                        break;
                    }
                }
                $owner = $this->option('owner') ?? ($interactive ? $this->ask('Responsible owner') : '');
                $proof = $this->option('evidence') ?? ($interactive ? $this->ask('Evidence reference or reason') : '');
                $days = $this->option('days') ?? config('owaspadvisor.assessment.valid_days');
                if ($interactive && ! $this->option('status') && ! $this->option('days')) {
                    $days = $this->ask('Review again in days', (string) $days);
                }
                if (! ctype_digit((string) $days)) {
                    throw new \RuntimeException('Expected whole days.');
                }
                $evidence->record($key, $row, $status, (string) $owner, (string) $proof, (int) $days, $this->option('due'));
            }
        }
        $results = $evidence->apply($rows)['rows'];
        $lines = [];
        if (isset(reset($results)['level'])) {
            $lines[] = 'OWASP ASVS 5.0.0 contributors · CC BY-SA 4.0 · https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release';
        }
        foreach ($results as $key => $row) {
            $lines[] = "$key   {$row['status']}   {$row['question']}";
        }

        return $this->emit($results, $lines);
    }
}
