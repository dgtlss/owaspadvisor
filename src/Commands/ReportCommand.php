<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Dgtlss\OWASPAdvisor\Reporting\Renderer;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;

final class ReportCommand extends Command
{
    protected $signature = 'owasp:report {--format=html} {--save}';

    protected $description = 'Render the latest saved audit';

    public function handle(History $history, Renderer $renderer): int
    {
        $latest = $history->reports()->current();
        if (! $latest) {
            $this->warn('Run owasp:audit --save first.');

            return 1;
        }
        $format = $this->option('format');
        if (! in_array($format, Renderer::FORMATS, true)) {
            return 2;
        }
        $content = $renderer->render($latest, $format);
        if ($this->option('save')) {
            $path = config('owaspadvisor.reporting.report_path').'/report-'.now()->format('Ymd-His-u').'.'.match ($format) {
                'console' => 'txt','junit' => 'xml',default => $format
            };
            $history->write($path, $content);
            $this->line($path);
        } else {
            $this->output->writeln($content, OutputInterface::OUTPUT_RAW);
        }

        return 0;
    }
}
