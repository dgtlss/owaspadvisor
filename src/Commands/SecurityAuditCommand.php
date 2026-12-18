<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Data\Severity;
use Dgtlss\OWASPAdvisor\OWASPAdvisor;
use Dgtlss\OWASPAdvisor\Reporting\Alerts;
use Dgtlss\OWASPAdvisor\Reporting\AuditCompleted;
use Dgtlss\OWASPAdvisor\Reporting\History;
use Dgtlss\OWASPAdvisor\Reporting\Renderer;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;

class SecurityAuditCommand extends Command
{
    protected $signature = 'owasp:audit {--warden= : Optional Warden JSON artifact} {--profile= : Assessment profile} {--level= : ASVS level} {--format= : console, json, html, sarif or junit} {--save : Store a private snapshot} {--only= : Comma-separated categories or IDs} {--new-only : Show and gate only new Advisor findings and check errors} {--min-score= : Minimum overall score from 0 to 100} {--fail-on= : low, medium, high or critical} {--ci : Default to high severity and disable decorative output} {--notify : Send a summary of new high-risk findings} {--github : Write workflow annotations to stderr}';

    protected $description = 'Review the running application against OWASP Advisor policies';

    public function handle(OWASPAdvisor $advisor, History $history, Renderer $renderer, Alerts $alerts): int
    {
        $profile = config('owaspadvisor.profile');
        try {
            if ($this->option('profile') !== null) {
                config(['owaspadvisor.profile' => $this->option('profile')]);
            }
            $level = $this->option('level');
            if ($level !== null && ! in_array($level, ['1', '2', '3'], true)) {
                throw new \InvalidArgumentException;
            }
            $config = config('owaspadvisor.reporting');
            $format = $this->option('format') ?? $config['output_format'];
            $threshold = $this->option('fail-on') ?? $config['fail_on'] ?? ($this->option('ci') ? 'high' : null);
            $min = $this->option('min-score') ?? $config['min_score'];
            if (! in_array($format, Renderer::FORMATS, true) || ($threshold !== null && ! Severity::tryFrom($threshold)) || ($min !== null && (! ctype_digit((string) $min) || $min > 100))) {
                throw new \InvalidArgumentException;
            }
            $only = $this->option('only');
            $report = $advisor->runSecurityAudit($only === null ? [] : array_map('trim', explode(',', $only)), $this->option('new-only'), $level === null ? null : (int) $level, $this->option('warden'));
            $previous = $history->reports($report['scope'])->current();
            if ($previous) {
                $report['comparison'] = $history->compare($report, $previous);
            }
            $failed = $min !== null && ($report['score'] === null || $report['score'] < $min);
            $display = $report;
            if ($this->option('new-only')) {
                $display['findings'] = array_values(array_filter($report['findings'], fn ($row) => ($row['new'] && ! $row['suppressed']) || $row['status'] === 'error'));
            }
            foreach ($display['findings'] as $row) {
                if ($row['suppressed'] || ! in_array($row['status'], ['fail', 'warning'])) {
                    continue;
                }
                if ($threshold && Severity::from($row['severity'])->weight() >= Severity::from($threshold)->weight()) {
                    $failed = true;
                }
                if ($this->option('github')) {
                    $escape = fn ($value) => strtr((string) $value, ['%' => '%25', "\r" => '%0D', "\n" => '%0A', ',' => '%2C', ':' => '%3A']);
                    $this->getOutput()->getErrorStyle()->writeln('::warning file='.$escape($row['path']).',line='.max(1, (int) $row['line']).'::'.$row['id'].' '.$escape($row['message']), OutputInterface::OUTPUT_RAW);
                }
            }
            $content = $renderer->render($display, $format);
            if ($this->option('ci') && $format === 'console') {
                $content = preg_replace('/^[█░]+\R/mu', '', $content);
            }
            $this->output->writeln($content, OutputInterface::OUTPUT_RAW);
            event(new AuditCompleted($report));
            $notify = $this->option('notify') || $config['notify_on_high_risk'];
            if ($notify) {
                $alerts->send($report);
            }
            if ($this->option('save') || $config['store_reports'] || $notify) {
                $path = $history->save($report, $format, $content);
                if ($format === 'console') {
                    $this->line('Saved '.$path);
                }
            }

            return $report['counts']['error'] ? 2 : (int) $failed;
        } catch (\Throwable $e) {
            $this->output->getErrorStyle()->writeln('Audit failed ('.class_basename($e).'). Check options, baseline, storage and delivery settings with owasp:doctor.');

            return 2;
        } finally {
            config(['owaspadvisor.profile' => $profile]);
        }
    }
}
