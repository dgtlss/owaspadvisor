<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

use Illuminate\Support\Arr;

final class Brief
{
    public function prepare(array $report, string $audience): array
    {
        $data = $report['assessment'];
        $actions = [];
        $scope = $data['controls'] + $data['asvs'];
        foreach ($data['advisories'] as $reference => $item) {
            if ($item['linked'] || ($item['tracked'] ?? false) || array_filter(array_column($item['steps'], 'review'))) {
                $scope += $item['steps'];
                if ($item['status'] === 'pending') {
                    $actions[] = [
                        'id' => $reference,
                        'group' => $item['title'],
                        'guidance' => 'OWASP Advisor checklist · '.$item['guidance'],
                        'publications' => $item['publications'] ?? [],
                        'status' => 'pending',
                        'owner' => $item['steps'][array_key_first($item['steps'])]['review']['owner'] ?? 'Unassigned',
                        'due' => null,
                    ];
                }
            }
        }

        foreach ($scope as $id => $row) {
            if (! in_array($row['status'], ['failed', 'expired', 'insufficient', 'changed'], true)) {
                continue;
            }
            $actions[] = [
                'id' => $id,
                'group' => $row['group'],
                'guidance' => $row['question'],
                'status' => $row['status'],
                'owner' => $row['review']['owner'] ?? 'Unassigned',
                'due' => $row['review']['due'] ?? null,
            ];
        }
        foreach ($report['findings'] as $row) {
            if (in_array($row['status'], ['fail', 'warning', 'error'], true)) {
                $actions[] = [
                    'id' => $row['id'],
                    'group' => $row['category'],
                    'guidance' => $row['fix'],
                    'status' => $row['status'],
                    'owner' => 'Unassigned',
                    'due' => null,
                ];
            }
        }
        $external = $data['warden'];
        $brief = Arr::only($report, [
            'application',
            'environment',
            'profile',
            'generated_at',
            'score',
            'grade',
            'coverage',
            'counts',
            'signoff',
        ]);
        $brief += [
            'audience' => $audience,
            'maturity' => $data['maturity'],
            'top10' => $data['top10'],
            'level' => $data['level'],
            'asvs' => $data['asvs_summary'],
            'actions_count' => count($actions),
            'external' => $external ? [
                'limitations' => $external['limitations'], 'gate' => $external['gate'] ?? 'not supplied',
                'scanned_at' => $external['scanned_at'],
                'audits' => array_keys($external['coverage']),
                'count' => count($external['findings']),
            ] : null,
            'comparison' => isset($report['comparison']) ? [
                'delta' => $report['comparison']['delta'],
                'resolved' => count($report['comparison']['resolved']),
                'introduced' => count($report['comparison']['introduced']),
            ] : null,
        ];
        if ($audience === 'client') {
            $brief['actions'] = $actions;
            $brief['controls'] = array_map(fn ($r) => ['question' => $r['question'], 'status' => $r['status'], 'expires' => $r['review']['expires'] ?? null], $data['controls']);
            $brief['resolved'] = array_values(array_unique(array_map(fn ($hash) => implode('-', array_slice(explode('-', $hash), 0, 2)), $report['comparison']['resolved'] ?? [])));
        }

        return $brief;
    }
}
