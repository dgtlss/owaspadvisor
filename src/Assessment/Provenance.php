<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use RuntimeException;

final class Provenance
{
    public static function label(array $publication): string
    {
        return match ($publication['provider'] ?? null) {
            'github-reviewed' => 'GitHub-reviewed',
            'maintainer' => 'Maintainer published',
            default => 'Legacy guidance without verified provenance',
        };
    }

    public static function reviewed(array $item): bool
    {
        $covered = [];
        foreach ($item['publications'] ?? [] as $publication) {
            if ($publication['provider'] === 'github-reviewed') {
                $covered = [...$covered, ...$publication['packages']];
            }
        }

        return ! array_diff(Advisories::packages($item), $covered);
    }

    public static function date(mixed $value): void
    {
        if (! is_string($value) || ! preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/D', $value) || gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($value)) !== $value) {
            throw new RuntimeException('Invalid catalogue timestamp.');
        }
    }

    public static function validate(string $id, array $item, array $watch): void
    {
        $publications = $item['publications'] ?? [];
        if (! is_array($publications) || ! array_is_list($publications) || ! $publications) {
            throw new RuntimeException('Missing upstream publication.');
        }
        $refs = $sources = $vendorLinks = $scope = [];
        foreach ($publications as $record) {
            $ghsa = $record['ghsa'] ?? '';
            $url = $record['url'] ?? '';
            $packages = $record['packages'] ?? [];
            if (! preg_match('/^GHSA(?:-[a-z0-9]{4}){3}$/D', $ghsa) || ! is_array($packages) || ! array_is_list($packages) || ! $packages || isset($sources[$url])) {
                throw new RuntimeException('Invalid upstream publication.');
            }
            self::date($record['published_at'] ?? null);
            self::date($record['updated_at'] ?? null);
            if (($record['provider'] ?? null) === 'github-reviewed' && $url === 'https://github.com/advisories/'.$ghsa) {
                self::date($record['reviewed_at'] ?? null);
                $allowed = $watch['packages'];
                if (isset($record['vendor_url'])) {
                    $vendor = $record['vendor_url'];
                    if (! preg_match('~^https://github\.com/([\w.-]+/[\w.-]+)/security/advisories/'.$ghsa.'$~D', $vendor, $match)
                        || ! array_intersect($packages, $watch['publishers'][$match[1]] ?? [])) {
                        throw new RuntimeException('Unexpected vendor link.');
                    }
                    $vendorLinks[$vendor] = true;
                }
            } elseif (($record['provider'] ?? null) === 'maintainer' && preg_match('~^https://github\.com/([\w.-]+/[\w.-]+)/security/advisories/'.$ghsa.'$~D', $url, $match)) {
                $allowed = $watch['publishers'][$match[1]] ?? [];
            } else {
                throw new RuntimeException('Unrecognised advisory publisher.');
            }
            if (count(array_filter($packages, 'is_string')) !== count($packages) || array_diff($packages, $allowed)) {
                throw new RuntimeException('Unverified publisher for package.');
            }
            $sources[$url] = true;
            $scope = [...$scope, ...$packages];
            $refs[] = $ghsa;
            if (isset($record['withdrawn_at'])) {
                throw new RuntimeException('Withdrawn advisory.');
            }
            if (isset($record['cve'])) {
                if (! preg_match('/^CVE-\d{4}-\d{4,}$/D', $record['cve'])) {
                    throw new RuntimeException('Invalid upstream CVE.');
                }
                $refs[] = $record['cve'];
            }
        }
        $expected = [$id, ...$item['aliases']];
        if (array_diff($expected, $refs) || array_diff($refs, $expected) || array_diff([$item['package'], ...array_values($item['packagist'] ?? [])], $scope)) {
            throw new RuntimeException('Advisory scope does not match publications.');
        }
        $symfony = str_starts_with($id, 'CVE-') && str_starts_with($item['package'], 'symfony/') && $item['source'] === 'https://symfony.com/'.strtolower($id);
        if (! isset($sources[$item['source']]) && ! isset($vendorLinks[$item['source']]) && ! $symfony) {
            throw new RuntimeException('Invalid advisory source.');
        }
        $control = $item['verification'] ?? [];
        if (($control['author'] ?? null) !== 'OWASP Advisor' || ($control['asvs'] ?? null) !== '5.0.0'
            || ! preg_match('/^V\d+\.\d+$/D', $control['section'] ?? '')
            || ! preg_match('/^[A-Z]+$/D', $control['template'] ?? '')
            || ! preg_match('~^https://cheatsheetseries\.owasp\.org/cheatsheets/[A-Za-z_0-9-]+_Cheat_Sheet\.html$~D', $control['cheat_sheet'] ?? '')) {
            throw new RuntimeException('Invalid verification mapping.');
        }
    }
}
