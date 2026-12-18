<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Console\Command;

final class CompareCommand extends Command
{
    protected $signature = 'owasp:compare';

    protected $description = 'Compare the latest two saved audits in the same scope';

    public function handle(History $history): int
    {
        $latest = $history->reports()->current();
        if (! $latest) {
            $this->warn('Run owasp:audit --save first.');

            return 1;
        }
        $pair = $history->reports($latest['scope']);
        $pair->next();
        $previous = $pair->current();
        if (! $previous) {
            $this->warn('Two matching audits required.');

            return 1;
        }
        $this->line(json_encode($history->compare($latest, $previous), JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));

        return 0;

    }
}
