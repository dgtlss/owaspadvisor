<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Assessment;

final class AdvisoriesCommand extends AssessmentCommand
{
    protected $signature = 'owasp:advisories {id?} {--pending} {--resolved} {--warden=} {--profile=} {--json}';

    protected $description = 'Review curated vendor follow-up guidance and supporting evidence';

    protected function executeReview(): int
    {
        if ($this->option('pending') && $this->option('resolved')) {
            return 2;
        }
        $data = app(Assessment::class)->build(path: $this->option('warden'));
        $id = $this->argument('id');
        $items = $data['advisories'];
        if ($id && ! isset($items[$id])) {
            throw new \RuntimeException('No curated entry for that ID.');
        }
        $lines = ['Guidance library · applicability requires review'];
        if ($data['warden']) {
            $lines[] = 'Warden coverage · '.(implode(', ', $data['warden']['limitations']) ?: 'reported audits only');
        }
        foreach ($items as $key => $item) {
            if (($id && $key !== $id) || ($this->option('pending') && $item['status'] !== 'pending') || ($this->option('resolved') && $item['status'] !== 'resolved')) {
                unset($items[$key]);

                continue;
            }
            $lines[] = "\n$key   {$item['status']}   {$item['title']}";
            $lines[] = $item['source'];
            $lines[] = $item['guidance'];
            if ($item['linked']) {
                $lines[] = 'Reported by Warden. Review outstanding findings.';
            }
            foreach ($item['steps'] as $step => $row) {
                $lines[] = "$step   {$row['status']}   {$row['question']}";
            }
        }

        return $this->emit(['items' => $items, 'limitations' => $data['warden']['limitations'] ?? null], $lines);
    }
}
