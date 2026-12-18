<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\Brief;
use Dgtlss\OWASPAdvisor\Reporting\History;
use Dgtlss\OWASPAdvisor\Reporting\Renderer;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;

final class ReportCommand extends Command
{
    protected $signature = 'owasp:report {--format=html} {--save} {--audience=developer} {--sign-off= : Record reviewer acknowledgement on this snapshot} {--snapshot= : Saved audit filename}';

    protected $description = 'Render the latest saved audit';

    public function handle(History $history, Renderer $renderer): int
    {
        $latest = null;
        foreach ($history->reports() as $file => $snapshot) {
            if (($this->option('snapshot') === null && $snapshot['application'] === config('app.name') && $snapshot['environment'] === app()->environment()) || $this->option('snapshot') === $file) {
                $latest = $snapshot;
                break;
            }
        }
        if (! $latest) {
            $this->warn('Run owasp:audit --save first.');

            return 1;
        }
        $format = $this->option('format');
        if (! in_array($format, Renderer::FORMATS, true)) {
            return 2;
        }
        $audience = $this->option('audience');
        if (! in_array($audience, ['developer', 'client', 'executive'], true)) {
            return 2;
        }
        if ($audience !== 'developer' && (! isset($latest['assessment']) || ! in_array($format, ['html', 'json'], true))) {
            return 2;
        }
        $digest = hash('sha256', json_encode($latest, JSON_THROW_ON_ERROR));
        $record = config('owaspadvisor.reporting.report_path').'/signoff-'.$digest.'.json';
        if ($this->option('sign-off') !== null) {
            $name = trim($this->option('sign-off'));
            if (! $name || file_exists($record)) {
                return 2;
            }
            $history->write($record, json_encode(['reviewer' => $name, 'time' => now()->toIso8601String(), 'snapshot' => $digest], JSON_THROW_ON_ERROR));
        }
        unset($latest['signoff']);
        if (is_file($record)) {
            $latest['signoff'] = json_decode(file_get_contents($record), true, 512, JSON_THROW_ON_ERROR);
        }
        if ($audience === 'developer') {
            $content = $renderer->render($latest, $format);
        } else {
            $brief = app(Brief::class)->prepare($latest, $audience);
            $content = $format === 'json' ? $renderer->render($brief, 'json') : view('owaspadvisor::brief', compact('brief'))->render();
        }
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
