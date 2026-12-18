<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\OWASPAdvisor;
use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Console\Command;

final class BaselineCommand extends Command
{
    protected $signature = 'owasp:baseline {--force}';

    protected $description = 'Record currently observed issues';

    public function handle(OWASPAdvisor $advisor, History $history): int
    {
        $file = config('owaspadvisor.baseline');
        if (file_exists($file) && ! $this->option('force')) {
            $this->error('Use --force to replace an existing baseline.');

            return 1;
        }
        $report = $advisor->audit(creating: true)->report();
        if ($report['counts']['error'] || ! $report['coverage']['evaluated']) {
            $this->error('Incomplete audit. Baseline unchanged.');

            return 2;
        }
        $history->write($file, json_encode(['schema' => 2, 'issues' => $report['issues']], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n");
        $this->info('Baseline written.');

        return 0;
    }
}
