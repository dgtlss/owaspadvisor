<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Assessment\Advisories;
use Dgtlss\OWASPAdvisor\Assessment\Assessment;
use Dgtlss\OWASPAdvisor\Assessment\Provenance;

final class AdvisoriesCommand extends AssessmentCommand
{
    protected $signature = 'owasp:advisories {id? : CVE, GHSA or PKSA identifier}
        {--package= : Exact Composer package} {--category= : OWASP category, e.g. A01}
        {--search= : Text in a title, identifier, package, guidance or checklist}
        {--reviewed : Require GitHub-reviewed coverage for every mapped package}
        {--linked : Only entries linked to supplied Warden findings}
        {--tracked : Only entries with reviews or mapped tests}
        {--details : Include sources and checklist steps in the list}
        {--pending} {--resolved} {--warden=} {--profile=} {--json}';

    protected $description = 'Browse offline advisory checklists and supporting evidence';

    protected function executeReview(): int
    {
        if ($this->option('pending') && $this->option('resolved')) {
            return 2;
        }
        $data = app(Assessment::class)->build(path: $this->option('warden'), catalogue: true);
        if ($this->option('linked') && ! $data['warden']) {
            throw new \RuntimeException('Supply a Warden report with --warden to filter linked entries.');
        }
        $items = $data['advisories'];
        $id = $this->argument('id');
        if ($id !== null) {
            $id = Advisories::resolve($items, $id);
            $items = [$id => $items[$id]];
        }
        $package = strtolower(trim((string) $this->option('package')));
        $category = strtoupper(trim((string) $this->option('category')));
        $search = trim((string) $this->option('search'));
        $lines = ['Catalogue snapshot · '.($data['catalogue_synced_at'] ?? 'legacy guidance')];
        if ($data['warden']) {
            $lines[] = 'Warden coverage · '.(implode(', ', $data['warden']['limitations']) ?: 'reported audits only');
        }
        foreach ($items as $key => $item) {
            $packages = Advisories::packages($item);
            $references = Advisories::references($key, $item);
            if (($package !== '' && ! in_array($package, $packages, true))
                || ($category !== '' && $item['category'] !== $category)
                || ($this->option('reviewed') && ! Provenance::reviewed($item))
                || ($this->option('linked') && ! $item['linked'])
                || ($this->option('tracked') && ! $item['tracked'])
                || ($this->option('pending') && $item['status'] !== 'pending')
                || ($this->option('resolved') && $item['status'] !== 'resolved')
                || ($search !== '' && stripos(implode(' ', [...$packages, ...$references, $item['title'], $item['guidance'], ...array_column($item['steps'], 'question')]), $search) === false)) {
                unset($items[$key]);

                continue;
            }
            $publisher = Provenance::label($item['publications'][0] ?? []);
            if ($publisher === 'GitHub-reviewed' && ! Provenance::reviewed($item)) {
                $publisher = 'Mixed sources';
            }
            $lines[] = "$key   $publisher   {$item['category']}   ".implode(', ', $packages)."   {$item['status']}   {$item['title']}".($item['linked'] ? '   [Warden]' : '');
            if ($id !== null || $this->option('details')) {
                foreach ($item['publications'] ?? [] as $record) {
                    $lines[] = Provenance::label($record).' · '.implode(', ', $record['packages']).' · published '.$record['published_at'].' · updated '.$record['updated_at'];
                    $lines[] = $record['url'];
                }
                if (! in_array($item['source'], array_column($item['publications'] ?? [], 'url'), true)) {
                    $lines[] = $item['source'];
                }
                if ($mapping = $item['verification'] ?? null) {
                    $lines[] = 'OWASP Advisor checklist · Related ASVS 5.0.0 section '.$mapping['section'];
                    $lines[] = $mapping['cheat_sheet'];
                }
                $lines[] = implode(' · ', $references);
                $lines[] = $item['guidance'];
                foreach ($item['steps'] as $step => $row) {
                    $lines[] = "$step   {$row['status']}   {$row['question']}";
                }
                $lines[] = '';
            }
        }

        array_unshift($lines, count($items).' of '.$data['catalogue_total'].' guides · Applicability requires review');
        if ($id === null && ! $this->option('details')) {
            $lines[] = 'Open a checklist with php artisan owasp:advisories <ID>';
        }

        return $this->emit(['items' => $items, 'catalogue_total' => $data['catalogue_total'], 'synced_at' => $data['catalogue_synced_at'], 'limitations' => $data['warden']['limitations'] ?? null], $lines);
    }
}
