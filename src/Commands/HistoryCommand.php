<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Console\Command;

final class HistoryCommand extends Command
{
    protected $signature = 'owasp:history';

    protected $description = 'List saved audits';

    public function handle(History $history): int
    {
        foreach ($history->reports() as $name => $report) {
            $this->line("$name   {$report['environment']}   {$report['grade']}   {$report['score']}");
        }

        return 0;
    }
}
