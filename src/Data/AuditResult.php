<?php

namespace Dgtlss\OWASPAdvisor\Data;

final readonly class AuditResult
{
    public function __construct(public array $findings, public array $resolved, public array $expired, public string $scope, public bool $baselineLoaded) {}

    public function report(): array
    {
        $counts = array_fill_keys(array_column(Status::cases(), 'value'), 0);
        $levels = array_fill_keys(array_column(Severity::cases(), 'value'), 0);
        $categories = [];
        $rules = [];
        $critical = false;
        $issues = [];
        foreach ($this->findings as $row) {
            $status = Status::from($row['status']);
            $counts[$status->value]++;
            $weight = Severity::from($row['severity'])->weight();
            $id = $row['id'];
            $cat = $row['category'];
            $rules[$id] ??= ['category' => $cat, 'weight' => 0, 'loss' => 0];
            if ($status->issue() || $status === Status::Pass) {
                $rules[$id]['weight'] = $weight;
            }
            if (! $status->issue()) {
                continue;
            }
            $levels[$row['severity']]++;
            $critical = $critical || $row['severity'] === 'critical';
            $rules[$id]['loss'] = max($rules[$id]['loss'], $weight * ($status === Status::Fail ? 1 : 0.5));
            $issues[] = $row['fingerprint'];
        }
        foreach ($rules as $rule) {
            $categories[$rule['category']][] = $rule;
        }
        $score = function ($items) {
            $total = array_sum(array_column($items, 'weight'));

            return $total ? (int) round(100 * (1 - array_sum(array_column($items, 'loss')) / $total)) : null;
        };
        ksort($categories);
        $overall = $score($rules);
        if ($critical && $overall !== null) {
            $overall = min(59, $overall);
        }
        $graded = count(array_filter(array_column($rules, 'weight')));

        return [
            'schema' => 2,
            'baseline_loaded' => $this->baselineLoaded,
            'generated_at' => now()->toIso8601String(),
            'application' => config('app.name'),
            'environment' => app()->environment(),
            'laravel' => app()->version(),
            'php' => PHP_VERSION,
            'profile' => config('owaspadvisor.profile'),
            'scope' => $this->scope,
            'score' => $overall,
            'grade' => match (true) {
                $overall === null => 'N/A',
                $overall >= 90 => 'A',
                $overall >= 80 => 'B',
                $overall >= 70 => 'C',
                $overall >= 60 => 'D',
                default => 'F'
            },
            'coverage' => ['evaluated' => $graded, 'total' => count($rules)],
            'counts' => $counts,
            'severity' => $levels,
            'categories' => array_map($score, $categories),
            'issues' => $issues,
            'resolved' => $this->resolved,
            'expired' => $this->expired,
            'findings' => $this->findings,
        ];
    }
}
