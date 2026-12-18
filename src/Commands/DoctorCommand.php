<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Knowledge;
use Dgtlss\OWASPAdvisor\OWASPAdvisor;
use Dgtlss\OWASPAdvisor\Reporting\Renderer;
use Illuminate\Console\Command;

final class DoctorCommand extends Command
{
    protected $signature = 'owasp:doctor';

    protected $description = 'Inspect requirements and configuration';

    public function handle(OWASPAdvisor $advisor): int
    {
        $report = config('owaspadvisor.reporting');
        $path = $report['report_path'];
        while (! file_exists($path) && $path !== dirname($path)) {
            $path = dirname($path);
        }
        $baseline = config('owaspadvisor.baseline');
        $checks = [
            'Writable report directory' => is_dir($path) && is_writable($path),
            'Known profile' => is_array(config('owaspadvisor.profiles.'.config('owaspadvisor.profile'))),
            'Guidance catalogue' => count(app(Knowledge::class)->active()['questions']) > 0,
            'ASVS level' => in_array(config('owaspadvisor.assessment.level'), [1, 2, 3], true),
            'Optional Warden input' => ! config('owaspadvisor.assessment.warden') || is_readable(config('owaspadvisor.assessment.warden')),
            'Valid report format' => in_array($report['output_format'], Renderer::FORMATS, true),
            'Known rule overrides' => ! array_diff(array_keys(config('owaspadvisor.rules')), array_keys($advisor->rules())),
            'Readable baseline or none configured' => ! file_exists($baseline) || (is_readable($baseline) && is_array(json_decode(file_get_contents($baseline), true)['issues'] ?? null)),
        ];
        if ($report['notify_on_high_risk']) {
            $checks['Notification channels configured'] = (bool) $report['notification_channels'];
            foreach ($report['notification_channels'] as $channel) {
                $checks['Delivery destination for '.$channel] = ! empty($report[$channel]);
            }
        }
        foreach ($checks as $name => $ok) {
            $this->line(($ok ? 'OK   ' : 'FAIL ').$name);
        }

        return (int) in_array(false, $checks, true);
    }
}
