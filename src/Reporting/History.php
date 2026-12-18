<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

use Illuminate\Support\Facades\File;

final class History
{
    public function write(string $path, string $data): void
    {
        if (is_link($path)) {
            throw new \RuntimeException('Refusing to replace a symbolic link.');
        }
        File::ensureDirectoryExists(dirname($path), 0700);
        File::replace($path, $data, 0600);
        if (! is_file($path) || file_get_contents($path) !== $data) {
            throw new \RuntimeException('Report write failed.');
        }
    }

    public function save(array $report, string $format, string $content): string
    {
        $file = config('owaspadvisor.reporting.report_path').'/audit-'.now()->utc()->format('Ymd-His-u').'-'.bin2hex(random_bytes(4));
        $this->write($file.'.json', json_encode($report, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT));
        if ($format === 'console' || $format === 'json') {
            return $file.'.json';
        }
        $path = $file.'.'.($format === 'junit' ? 'xml' : $format);
        $this->write($path, $content);

        return $path;
    }

    public function reports(?string $scope = null): \Generator
    {
        $files = glob(config('owaspadvisor.reporting.report_path').'/audit-*.json') ?: [];
        rsort($files);
        foreach ($files as $file) {
            $data = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
            if (($data['schema'] ?? null) === 2 && (! $scope || $data['scope'] === $scope)) {
                yield basename($file) => $data;
            }
        }
    }

    public function compare(array $current, array $previous): array
    {
        $incomplete = [];
        foreach ($current['findings'] as $row) {
            if (in_array($row['status'], ['unknown', 'skipped', 'error'], true)) {
                $incomplete[$row['id']] = true;
            }
        }
        $missing = array_diff($previous['issues'], $current['issues']);
        $resolved = array_filter($missing, fn ($key) => ! isset($incomplete[implode('-', array_slice(explode('-', $key), 0, 2))]));

        return [
            'delta' => isset($current['score'],$previous['score']) ? $current['score'] - $previous['score'] : null,
            'introduced' => array_values(array_diff($current['issues'], $previous['issues'])),
            'resolved' => array_values($resolved),
            'unverified' => array_values(array_diff($missing, $resolved)),
        ];
    }
}
