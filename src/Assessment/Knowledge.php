<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use Dgtlss\OWASPAdvisor\Data\Rule;
use Illuminate\Support\Facades\Http;
use RuntimeException;

final class Knowledge
{
    private const DIR = __DIR__.'/../../resources/knowledge/';

    public function __construct(private Files $files) {}

    private function path(): string
    {
        return $this->files->root().'/knowledge.json';
    }

    public function active(): array
    {
        $path = $this->path();

        return $this->unpack(is_file($path) ? $this->files->json($path)['current'] : null);
    }

    private function unpack(?array $envelope, bool $install = false): array
    {
        if ($envelope === null) {
            return $this->validate($this->files->json(self::DIR.'guidance.json'));
        }
        $data = base64_decode($envelope['payload'] ?? '', true);
        $key = base64_decode((string) config('owaspadvisor.assessment.public_key'), true);
        $signature = base64_decode($envelope['signature'] ?? '', true);
        if (! $data || ! $signature || ! $key || ! sodium_crypto_sign_verify_detached($signature, $data, $key)) {
            throw new RuntimeException('Invalid signature.');
        }

        return $this->validate(json_decode($data, true, 20, JSON_THROW_ON_ERROR), ! $install);
    }

    private function validate(array $pack, bool $allowLegacy = false): array
    {
        if (! preg_match('/^\d+\.\d+\.\d+$/D', $pack['version'] ?? '') || ! is_array($pack['questions'] ?? null) || ! is_array($pack['advisories'] ?? null) || ! $pack['questions'] || ! $pack['advisories']) {
            throw new RuntimeException('Invalid guidance.');
        }
        foreach ($pack['questions'] as $id => $row) {
            if (! preg_match('/^[A-Z]+-[0-9]+$/D', $id) || ! is_array($row) || ! array_is_list($row) || count($row) !== 4 || count(array_filter($row, 'is_string')) !== 4 || ! isset(Rule::CATEGORIES[$row[2]])) {
                throw new RuntimeException('Invalid question.');
            }
        }
        $legacy = $allowLegacy && ! isset($pack['synced_at']);
        if (! $legacy) {
            Provenance::date($pack['synced_at'] ?? null);
        }
        $watch = $this->files->json(self::DIR.'watchlist.json');
        $seen = [];
        foreach ($pack['advisories'] as $id => $item) {
            if (! is_array($item['steps'] ?? null) || ! is_array($item['aliases'] ?? null) || ! array_is_list($item['aliases']) || count(array_filter($item['aliases'], 'is_string')) !== count($item['aliases'])) {
                throw new RuntimeException;
            }
            foreach (['package', 'title', 'category', 'source', 'guidance'] as $field) {
                if (! is_string($item[$field] ?? null) || ! trim($item[$field])) {
                    throw new RuntimeException;
                }
            }
            if (! isset(Rule::CATEGORIES[$item['category']])) {
                throw new RuntimeException;
            }
            if (! is_string($id) || ! preg_match('/^(CVE|GHSA)-/', $id) || ! str_starts_with($item['source'], 'https://') || ! filter_var($item['source'], FILTER_VALIDATE_URL) || empty($item['steps']['PATCH'])) {
                throw new RuntimeException('Invalid advisory.');
            }
            if (array_key_exists('packagist', $item) && ! is_array($item['packagist'])) {
                throw new RuntimeException('Invalid package references.');
            }
            foreach ($item['packagist'] ?? [] as $reference => $name) {
                if (! is_string($name) || ! is_string($reference) || ! str_starts_with($reference, 'PKSA-')) {
                    throw new RuntimeException('Invalid Packagist reference.');
                }
            }
            foreach ($item['aliases'] as $alias) {
                if (str_starts_with(strtoupper($alias), 'PKSA-')) {
                    throw new RuntimeException('Packagist references require a package.');
                }
            }
            foreach (Advisories::packages($item) as $package) {
                if (! preg_match('~^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$~D', $package)) {
                    throw new RuntimeException('Invalid Composer package.');
                }
            }
            foreach (Advisories::references($id, $item) as $reference) {
                $key = strtoupper($reference);
                if (isset($seen[$key]) || ! preg_match('/^'.Advisories::REFERENCE.'$/iD', $reference)) {
                    throw new RuntimeException('Invalid or duplicate advisory reference.');
                }
                $seen[$key] = true;
            }
            if (! $legacy || isset($item['publications']) || isset($item['verification'])) {
                Provenance::validate($id, $item, $watch);
            }
            foreach ($item['steps'] as $step => $question) {
                if (! is_string($step) || ! preg_match('/^[A-Z0-9_]+$/D', $step) || ! is_string($question) || trim($question) === '') {
                    throw new RuntimeException;
                }
            }
        }

        return $pack;
    }

    public function update(?string $source, bool $check, bool $rollback): string
    {
        $path = $this->path();
        if ($rollback) {
            $this->files->change($path, function ($state) {
                if (! array_key_exists('previous', $state)) {
                    throw new RuntimeException('No rollback.');
                }
                $this->unpack($state['previous']);

                return ['current' => $state['previous'], 'highest' => $state['highest']];
            });

            return 'Restored '.$this->active()['version'];
        }
        if ($source !== null && str_contains($source, '://')) {
            throw new RuntimeException('Use a local file or configure an HTTPS feed.');
        }
        $source ??= config('owaspadvisor.assessment.knowledge_source');
        if (! $source) {
            return 'Offline guidance '.$this->active()['version'].'. Configure a signed feed or supply --file.';
        }
        if (str_starts_with($source, 'https://')) {
            $response = Http::withoutRedirecting()->timeout(10)->withOptions(['progress' => static function ($total, $received) {
                if (max($total, $received) > 4194304) {
                    throw new RuntimeException;
                }
            }])->get($source);
            if (! $response->successful() || strlen($response->body()) > 4194304) {
                throw new RuntimeException('Update failed.');
            }
            $envelope = $response->json();
        } else {
            $envelope = $this->files->json($source);
        }
        if (! is_array($envelope) || array_diff(array_keys($envelope), ['signature', 'payload']) || strlen(json_encode($envelope, JSON_THROW_ON_ERROR)) > 4194304) {
            throw new RuntimeException;
        }
        $pack = $this->unpack($envelope, true);
        $areas = array_column($pack['questions'], 0);
        foreach (config('owaspadvisor.profiles') as $profile) {
            if (array_diff($profile, $areas)) {
                throw new RuntimeException('Missing configured review area.');
            }
        }
        $version = $pack['version'];
        $current = $this->active();
        $changes = '';
        foreach (['questions', 'advisories'] as $section) {
            foreach (array_unique(array_merge(array_keys($current[$section]), array_keys($pack[$section]))) as $id) {
                if (($current[$section][$id] ?? null) !== ($pack[$section][$id] ?? null)) {
                    $changes .= " $id";
                }
            }
        }
        if ($check) {
            return "Active {$current['version']}, candidate $version. Changed IDs".$changes;
        }
        $this->files->change($path, function ($state) use ($envelope, $version) {
            $previous = $state['current'] ?? null;
            if (version_compare($version, $state['highest'] ?? $this->unpack($previous)['version'], '<=')) {
                throw new RuntimeException('Refusing replay.');
            }

            return ['current' => $envelope, 'previous' => $previous, 'highest' => $version];
        });

        return "Installed $version";
    }

    public function requirements(int $level): array
    {
        if ($level < 1 || $level > 3) {
            throw new RuntimeException('Invalid level.');
        }
        $csv = new \SplFileObject(self::DIR.'asvs.csv');
        $csv->fgetcsv(',', '"', '');
        $rows = [];
        while (($line = $csv->fgetcsv(',', '"', '')) !== false) {
            if ($line === [null]) {
                continue;
            }
            [$chapter,$group,,,$id,$question,$minimum] = $line;
            if ((int) $minimum <= $level) {
                $rows['v5.0.0-'.substr($id, 1)] = ['group' => $group, 'question' => $question, 'level' => (int) $minimum, 'chapter' => $chapter];
            }
        }

        return $rows;
    }
}
