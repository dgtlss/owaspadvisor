<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use RuntimeException;

final class Evidence
{
    public const STATES = ['verified', 'failed', 'insufficient', 'not-applicable'];

    public function __construct(private Files $files) {}

    public function records(): array
    {
        $path = $this->files->path('reviews');

        return is_file($path) ? $this->files->json($path) : [];
    }

    public function record(string $id, array $definition, string $status, string $owner, string $evidence, int $days, ?string $due): void
    {
        if (! in_array($status, self::STATES, true) || trim($owner) === '' || trim($evidence) === '' || $days < 1 || $days > 3650) {
            throw new RuntimeException('Invalid review.');
        }
        if ($due !== null && (! preg_match('/^\d{4}-\d{2}-\d{2}$/D', $due) || date('Y-m-d', strtotime($due) ?: 0) !== $due)) {
            throw new RuntimeException('Invalid deadline.');
        }
        $row = compact('status', 'owner', 'evidence', 'due') + [
            'reviewed' => now()->toIso8601String(),
            'expires' => now()->addDays($days)->toDateString(),
            'definition' => self::digest($definition),
        ];
        $this->files->change($this->files->path('reviews'), function ($rows) use ($id, $row) {
            $rows[$id] = $row;

            return $rows;
        });
    }

    public static function digest(array $definition): string
    {
        return hash('sha256', json_encode($definition, JSON_THROW_ON_ERROR));
    }

    public function import(string $path, array $definitions): void
    {
        $xml = $this->files->read($path);
        if (str_contains($xml, "\0") || stripos($xml, '<!DOCTYPE') !== false) {
            throw new RuntimeException('Unsupported XML.');
        }
        $suite = simplexml_load_string($xml, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        if ($suite === false || ! in_array($suite->getName(), ['testsuite', 'testsuites'], true)) {
            throw new RuntimeException('Invalid JUnit file.');
        }
        $tests = [];
        foreach ($suite->xpath('//testcase') ?: [] as $case) {
            $class = (string) ($case['class'] ?? $case['classname']);
            if ($class === '' || (string) $case['name'] === '') {
                continue;
            }
            $key = $class.'::'.(string) $case['name'];
            $result = match (true) {
                isset($case->error),isset($case->failure) => 'failed',
                isset($case->skipped),isset($case->incomplete),isset($case->warning),(string) $case['assertions'] === '0' => 'unverified',
                default => 'passed',
            };
            $tests[$key][] = $result;
        }
        if (! $tests) {
            throw new RuntimeException('Empty JUnit file.');
        }
        $mapping = config('owaspadvisor.assessment.tests');
        if (! $mapping) {
            throw new RuntimeException('No configured tests.');
        }
        $mapped = [];
        foreach ($mapping as $id => $names) {
            if (! isset($definitions[$id]) || ! is_array($names) || ! $names) {
                throw new RuntimeException('Unknown requirement or empty test list.');
            }
            $results = [];
            foreach ($names as $name) {
                if (! is_string($name) || ! str_contains($name, '::')) {
                    throw new RuntimeException;
                }
                $values = $tests[$name] ?? [];
                $results[$name] = in_array('failed', $values, true) ? 'failed' : ($values === ['passed'] ? 'passed' : 'unverified');
            }
            $mapped[$id] = ['results' => $results, 'definition' => self::digest($definitions[$id])];
        }
        $run = [
            'imported' => now()->toIso8601String(),
            'modified' => filemtime($path),
            'sha256' => hash('sha256', $xml),
            'mapped' => $mapped,
        ];
        $this->files->change($this->files->path('tests'), fn () => $run);
    }

    public function apply(array $definitions, ?array $reviews = null): array
    {
        $reviews ??= $this->records();
        $path = $this->files->path('tests');
        $run = is_file($path) ? $this->files->json($path) : [];
        $age = time() - ($run['modified'] ?? 0);
        $fresh = $age >= -300 && $age <= config('owaspadvisor.assessment.max_age_hours') * 3600;
        $mapping = config('owaspadvisor.assessment.tests');
        $rows = [];
        foreach ($definitions as $id => $definition) {
            $digest = self::digest($definition);
            $review = $reviews[$id] ?? null;
            $status = 'awaiting';
            if ($review) {
                $status = match (true) {
                    $review['definition'] !== $digest => 'changed',
                    $review['expires'] < now()->toDateString() => 'expired',
                    $review['status'] === 'verified' => 'manual',
                    default => $review['status']
                };
            }
            $runItem = $run['mapped'][$id] ?? null;
            $test = 'unmapped';
            if (isset($mapping[$id])) {
                $test = match (true) {
                    ! $runItem => 'missing',
                    ! $fresh => 'stale',
                    $runItem['definition'] !== $digest || array_keys($runItem['results']) !== $mapping[$id] => 'changed',
                    in_array('failed', $runItem['results'], true) => 'failed',
                    in_array('unverified', $runItem['results'], true) => 'incomplete',
                    default => 'passed'
                };
            }
            if ($test === 'failed') {
                $status = 'failed';
            } elseif ($test === 'passed' && in_array($status, ['awaiting', 'expired', 'changed', 'manual'], true)) {
                $status = 'automatic';
            }
            $rows[$id] = $definition + compact('status', 'test', 'review') + ['mapped_tests' => $mapping[$id] ?? [], 'outcomes' => $runItem['results'] ?? []];
        }

        return ['rows' => $rows, 'test_run' => array_intersect_key($run, array_flip(['imported', 'modified', 'sha256']))];
    }
}
