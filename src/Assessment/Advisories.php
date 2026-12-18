<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use RuntimeException;

final class Advisories
{
    public const REFERENCE = '(?:(?:GHSA|PKSA)(?:-[a-z0-9]{4}){3}|CVE-\d{4}-\d{4,})';

    public static function packages(array $item): array
    {
        $packages = [$item['package'], ...array_values($item['packagist'] ?? [])];
        foreach ($item['publications'] ?? [] as $record) {
            $packages = [...$packages, ...$record['packages']];
        }

        return array_values(array_unique($packages));
    }

    public static function references(string $id, array $item): array
    {
        return [$id, ...$item['aliases'], ...array_keys($item['packagist'] ?? [])];
    }

    public static function resolve(array $items, string $reference): string
    {
        foreach ($items as $id => $item) {
            if (in_array(strtoupper($reference), array_map('strtoupper', self::references($id, $item)), true)) {
                return $id;
            }
        }

        throw new RuntimeException('No curated entry for that ID.');
    }

    public static function links(array $items, array $findings): array
    {
        if (! $findings) {
            return [];
        }

        $index = [];
        foreach ($items as $id => $item) {
            foreach (self::packages($item) as $package) {
                foreach ([$id, ...$item['aliases']] as $reference) {
                    $index[$package][strtoupper($reference)] = $id;
                }
            }
            foreach ($item['packagist'] ?? [] as $reference => $package) {
                $index[$package][strtoupper($reference)] = $id;
            }
        }

        $links = [];
        foreach ($findings as $finding) {
            foreach ($finding['references'] as $reference) {
                $id = $index[$finding['package']][$reference] ?? null;
                if ($id !== null) {
                    $links[$id][$finding['fingerprint']] = $finding['fingerprint'];
                }
            }
        }

        return array_map('array_values', $links);
    }
}
