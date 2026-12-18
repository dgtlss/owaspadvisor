<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Console\Command;

final class FixCommand extends Command
{
    protected $signature = 'owasp:fix {--dry-run}';

    protected $description = 'Preview or confirm a reversible change to APP_DEBUG';

    public function handle(History $history): int
    {

        $file = app()->environmentFilePath();
        if (! is_file($file) || is_link($file)) {
            return 1;
        }
        $source = file_get_contents($file);
        if (preg_match_all('/^\s*(?:export\s+)?APP_DEBUG\s*=/m', $source) !== 1) {
            return 1;
        }
        $new = preg_replace('/^APP_DEBUG=(?:true|1)(?=[ \t]*(?:#.*)?\r?$)/m', 'APP_DEBUG=false', $source, 1);
        if ($new === $source) {
            $this->line('No supported change.');

            return 0;
        }
        $this->line('APP_DEBUG=true → APP_DEBUG=false');
        if ($this->option('dry-run') || ! $this->input->isInteractive() || ! $this->confirm('Back up the environment file and apply this change?')) {
            return 0;
        }
        $backup = storage_path('app/private/owaspadvisor/'.bin2hex(random_bytes(8)).'.bak');
        $history->write($backup, $source);
        if (file_get_contents($file) !== $source) {
            return 1;
        }
        $mode = fileperms($file) & 0777;
        $history->write($file, $new);
        chmod($file, $mode);
        $this->info("Restore from $backup if needed. Rebuild cached configuration.");

        return 0;

    }
}
