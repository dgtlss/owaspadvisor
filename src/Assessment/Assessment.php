<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use Composer\InstalledVersions;

final class Assessment
{
    public function __construct(private Knowledge $knowledge, private Evidence $evidence, private WardenReport $warden) {}

    public function definitions(array $pack): array
    {
        $profile = config('owaspadvisor.profile');
        $groups = config('owaspadvisor.profiles')[$profile] ?? null;
        if (is_array($groups) && array_diff($groups, array_column($pack['questions'], 0))) {
            throw new \RuntimeException('Unknown review area. Refresh your published profile settings.');
        }
        if (! is_array($groups)) {
            throw new \RuntimeException('Unknown profile.');
        }
        $rows = [];
        foreach ($pack['questions'] as $id => [$area,$group,$category,$question]) {
            if (in_array($area, $groups, true)) {
                $rows[$id] = compact('group', 'category', 'question', 'area');
            }
        }
        if (isset($rows['TENANT-4']) && in_array('tenancy', $groups, true)) {
            foreach ([
                'stancl/tenancy' => 'Verify tenancy initialization and cleanup around worker bootstrappers.',
                'spatie/laravel-multitenancy' => 'Verify tenant switching tasks and worker state reset.',
            ] as $package => $guidance) {
                if (InstalledVersions::isInstalled($package)) {
                    $rows['TENANT-4']['question'] .= ' '.$guidance;
                }
            }
        }
        foreach ($pack['advisories'] as $key => $item) {
            // Identifier-only additions keep evidence for unchanged checklist content valid.
            $definition = $item;
            unset($definition['packagist'], $definition['publications'], $definition['verification']);
            if (str_starts_with($key, 'GHSA-')) {
                $definition['aliases'] = array_values(array_filter($item['aliases'], fn ($alias) => ! str_starts_with($alias, 'CVE-')));
            }
            $packages = Advisories::packages($item);
            if (count($packages) > 1) {
                $definition['packages'] = $packages;
            }
            $revision = Evidence::digest($definition);
            foreach ($item['steps'] as $step => $question) {
                $rows[$key.'.'.$step] = [
                    'group' => $key,
                    'category' => $item['category'],
                    'question' => $question,
                    'area' => 'advisory',
                    'revision' => $revision,
                ];
            }
        }

        return $rows + $this->knowledge->requirements(3);
    }

    public function build(?int $level = null, ?string $path = null, bool $catalogue = false): array
    {
        $level ??= config('owaspadvisor.assessment.level');
        if ($level < 1 || $level > 3) {
            throw new \InvalidArgumentException;
        }
        $pack = $this->knowledge->active();
        $external = $this->warden->read($path);
        $total = count($pack['advisories']);
        $links = Advisories::links($pack['advisories'], $external['findings'] ?? []);
        $reviews = $this->evidence->records();
        $tracked = [];
        foreach (array_keys($reviews + config('owaspadvisor.assessment.tests')) as $key) {
            $tracked[explode('.', $key, 2)[0]] = true;
        }
        if (! $catalogue) {
            $pack['advisories'] = array_intersect_key($pack['advisories'], $tracked + $links);
        }
        $data = $this->evidence->apply($this->definitions($pack), $reviews);
        $controls = $standard = $steps = $coverage = $categories = [];
        foreach ($data['rows'] as $id => $row) {
            if (isset($row['level'])) {
                if ($row['level'] > $level) {
                    continue;
                }
                $standard[$id] = $row;
            } elseif ($row['area'] === 'advisory') {
                $steps[$row['group']][$id] = $row;

                continue;
            } else {
                $controls[$id] = $row;
                $categories[$row['category']][] = $row;
            }
            $key = isset($row['level']) ? $row['chapter'].' '.$row['group'] : $row['group'];
            $coverage[$key][] = $row;
        }
        $advisories = [];
        foreach ($pack['advisories'] as $id => $item) {
            $linked = $links[$id] ?? [];
            $statuses = array_column($steps[$id], 'status');
            $resolved = ! $linked && ! array_diff($statuses, ['manual', 'automatic', 'not-applicable']);
            $advisories[$id] = array_replace($item, ['steps' => $steps[$id], 'linked' => $linked, 'tracked' => isset($tracked[$id]), 'status' => $resolved ? 'resolved' : 'pending']);
        }
        $verified = count(array_filter($controls, fn ($row) => in_array($row['status'], ['manual', 'automatic'], true)));
        $open = array_filter($controls, fn ($row) => $row['status'] !== 'not-applicable');
        $percent = $open ? (int) floor(100 * $verified / count($open)) : 0;
        $maturity = 1;
        if ($percent >= 25) {
            $maturity = 2;
        }
        if ($percent >= 60 && ! in_array('failed', array_column($controls, 'status'), true)) {
            $maturity = 3;
        }
        if ($maturity === 3 && $percent >= 90 && in_array('automatic', array_column($controls, 'status'), true)) {
            $maturity = 4;
        }
        if ($maturity === 4 && $percent === 100 && in_array($controls['EVENT-1']['status'] ?? null, ['automatic', 'manual'], true) && in_array($controls['RECOVERY-1']['status'] ?? null, ['automatic', 'manual'], true) && count(array_filter($open, fn ($r) => $r['test'] === 'passed')) >= count($open) / 2) {
            $maturity = 5;
        }
        $maturity = [
            'level' => $maturity,
            'label' => [1 => 'Initial', 2 => 'Managed', 3 => 'Defined', 4 => 'Verified', 5 => 'Continuous'][$maturity],
            'percent' => $percent,
        ];
        $summary = fn ($items) => [
            'total' => count($items),
            'statuses' => array_count_values(array_column($items, 'status')),
            'tests' => array_count_values(array_column($items, 'test')),
        ];
        ksort($categories);

        return [
            'version' => $pack['version'],
            'profile' => config('owaspadvisor.profile'),
            'level' => $level,
            'controls' => $controls,
            'top10' => array_map($summary, $categories),
            'attribution' => 'OWASP ASVS 5.0.0 contributors · CC BY-SA 4.0 · https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release',
            'asvs' => $standard,
            'asvs_summary' => $summary($standard),
            'coverage' => array_map($summary, $coverage),
            'test_run' => $data['test_run'],
            'maturity' => $maturity,
            'catalogue_total' => $total,
            'catalogue_synced_at' => $pack['synced_at'] ?? null,
            'advisories' => $advisories,
            'warden' => $external,
        ];
    }
}
