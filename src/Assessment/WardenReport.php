<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use Dgtlss\OWASPAdvisor\Data\Severity;
use RuntimeException;

final class WardenReport
{
    public function __construct(private Files $files) {}

    public function read(?string $path): ?array
    {
        $path ??= config('owaspadvisor.assessment.warden');
        if ($path === null) {
            return null;
        }
        $data = $this->files->json($path);
        $schema = $data['schema_version'] ?? '';
        $run = $data['run'] ?? [];
        if (! in_array($schema, ['2.0.0', '2.1.0', 'warden.partial.v1'], true) || ! is_array($data['findings'] ?? null) || ! array_is_list($data['findings']) || ! is_array($data['audits'] ?? null) || ! is_array($data['errors'] ?? null) || ! isset($run['profile'],$run['scope'],$run['status'],$run['scanned_at'])) {
            throw new RuntimeException('Unsupported Warden report.');
        }
        $date = $run['scanned_at'];
        if (! is_string($date) || ! preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/D', $date)) {
            throw new RuntimeException('Invalid timestamp.');
        }
        $timestamp = new \DateTimeImmutable($date);
        if (\DateTimeImmutable::getLastErrors() !== false) {
            throw new RuntimeException('Invalid scan time.');
        }
        if (! is_string($run['profile']) || ! is_string($run['scope'])) {
            throw new RuntimeException('Invalid scan context.');
        }
        $age = time() - $timestamp->getTimestamp();
        $limitations = [];
        if ($schema === 'warden.partial.v1') {
            $limitations[] = 'partial';
        }
        if ($age < -300 || $age > 3600 * config('owaspadvisor.assessment.max_age_hours')) {
            $limitations[] = 'stale or future timestamp';
        }
        if ($run['status'] !== 'completed' || $data['errors'] || ! $data['audits'] || ($data['summary']['errors'] ?? 0) !== 0 || ($data['gate']['exit_code'] ?? 0) === 2) {
            $limitations[] = 'incomplete';
        }
        if (isset($data['summary']['total']) && $data['summary']['total'] !== count($data['findings'])) {
            $limitations[] = 'finding count mismatch';
        }
        $coverage = [];
        foreach ($data['audits'] as $audit) {
            if (! is_string($audit['id'] ?? null)) {
                throw new RuntimeException;
            }
            if (($audit['status'] ?? null) !== 'completed' || ! empty($audit['errors']) || ! empty($audit['coverage']['errors'])) {
                $limitations[] = 'incomplete';
            }
            $coverage[$audit['id']] = [
                'status' => $audit['status'] ?? 'unknown',
                'scanned' => $audit['coverage']['scanned'] ?? null,
                'skipped' => $audit['coverage']['skipped'] ?? null,
                'errors' => $audit['coverage']['errors'] ?? null,
            ];
        }
        $items = [];
        foreach ($data['findings'] as $f) {
            $fingerprint = $f['fingerprint'] ?? '';
            foreach (['reference', 'remediation', 'package'] as $field) {
                if (isset($f[$field]) && ! is_string($f[$field])) {
                    throw new RuntimeException('Invalid external evidence.');
                }
            }
            if (! preg_match('/^[0-9a-f]{64}$/D', $fingerprint) || ! is_string($f['id'] ?? null) || ! is_string($f['title'] ?? null) || ! Severity::tryFrom($f['severity'] ?? '')) {
                throw new RuntimeException('Invalid finding.');
            }
            preg_match_all('/\b(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,})\b/i', implode(' ', [$f['id'], $f['reference'] ?? '', $f['title']]), $matches);
            $row = [
                'id' => $f['id'],
                'fingerprint' => $fingerprint,
                'blocking' => $f['blocking'] ?? null,
                'title' => $f['title'],
                'category' => $this->category($f['id']),
                'severity' => $f['severity'],
                'package' => $f['package'] ?? null,
                'references' => array_values(array_unique(array_map('strtoupper', $matches[0]))),
                'guidance' => $f['remediation'] ?? 'Review the original finding with its owner.',
            ];
            if (isset($items[$fingerprint]) && $items[$fingerprint] !== $row) {
                throw new RuntimeException('Conflicting evidence.');
            }
            $items[$fingerprint] = $row;
        }

        return [
            'schema' => $schema,
            'gate' => match ($data['gate']['exit_code'] ?? null) {
                0 => 'passed',1 => 'blocked',2 => 'error',default => 'not supplied'
            },
            'version' => $data['warden_version'] ?? null,
            'artifact_sha256' => hash_file('sha256', $path),
            'scanned_at' => $date,
            'profile' => $run['profile'],
            'scope' => $run['scope'],
            'limitations' => array_values(array_unique($limitations)),
            'coverage' => $coverage,
            'ignored' => count($data['ignored_findings'] ?? []),
            'findings' => array_values($items),
        ];
    }

    private function category(string $id): string
    {
        return match (true) {
            str_starts_with($id, 'composer.'),str_starts_with($id, 'npm.'),str_starts_with($id, 'supply-chain.'),str_starts_with($id, 'platform.') => 'A03',
            (bool) preg_match('/authorization|cors|ssrf|path-traversal|redirect|csrf/', $id) => 'A01',
            (bool) preg_match('/sql|command|xss|blade/', $id) => 'A05',
            (bool) preg_match('/password|session|sanctum|passport|throttle/', $id) => 'A07',
            (bool) preg_match('/tls|cipher|hash|app-key|rng/', $id) => 'A04',
            str_contains($id, 'log') => 'A09',
            str_contains($id, 'deserialization') => 'A08',
            str_starts_with($id, 'laravel.'),str_starts_with($id, 'source.secrets.') => 'A02',
            default => 'Unmapped'
        };
    }
}
