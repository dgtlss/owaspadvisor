<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;

final class AsvsCommand extends AssessmentCommand
{
    protected $signature = 'owasp:asvs {--level=} {--details} {--profile=} {--json}';

    protected $description = 'Review cumulative OWASP ASVS 5.0.0 requirements and evidence';

    protected function executeReview(): int
    {
        $result = app(Assessment::class)->build($this->level());
        $lines = ['OWASP ASVS 5.0.0 · Level '.$result['level'].' · '.$result['asvs_summary']['total'].' requirements'];
        $chapters = [];
        foreach ($result['asvs'] as $id => $row) {
            $group = $row['chapter'].' '.$row['group'];
            $chapters[$group][] = $row['status'];
            if ($this->option('details')) {
                $lines[] = "$id   {$row['status']}   {$row['question']}";
            }
        }
        foreach ($chapters as $group => $states) {
            $lines[] = $group.'   '.count(array_intersect($states, ['manual', 'automatic'])).'/'.count($states).' verified';
        }
        foreach ($result['asvs_summary']['statuses'] as $name => $count) {
            $lines[] = "$name   $count";
        }
        $notice = 'OWASP ASVS 5.0.0 contributors · CC BY-SA 4.0 · https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release';
        $lines[] = $notice;

        return $this->emit([
            'notice' => $notice,
            'level' => $result['level'],
            'summary' => $result['asvs_summary'],
            'requirements' => $result['asvs'],
        ], $lines);
    }
}
