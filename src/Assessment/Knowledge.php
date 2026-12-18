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

    private function unpack(?array $envelope): array
    {
        if ($envelope === null) {
            return $this->files->json(self::DIR.'guidance.json');
        }
        $data = base64_decode($envelope['payload'] ?? '', true);
        $key = base64_decode((string) config('owaspadvisor.assessment.public_key'), true);
        $signature = base64_decode($envelope['signature'] ?? '', true);
        if (! $data || ! $signature || ! $key || ! sodium_crypto_sign_verify_detached($signature, $data, $key)) {
            throw new RuntimeException('Invalid signature.');
        }
        $pack = json_decode($data, true, 20, JSON_THROW_ON_ERROR);
        if (! preg_match('/^\d+\.\d+\.\d+$/D', $pack['version'] ?? '') || ! is_array($pack['questions'] ?? null) || ! is_array($pack['advisories'] ?? null) || ! $pack['questions'] || ! $pack['advisories']) {
            throw new RuntimeException('Invalid guidance.');
        }
        foreach ($pack['questions'] as $id => $row) {
            if (! preg_match('/^[A-Z]+-[0-9]+$/D', $id) || ! is_array($row) || ! array_is_list($row) || count($row) !== 4 || count(array_filter($row, 'is_string')) !== 4 || ! isset(Rule::CATEGORIES[$row[2]])) {
                throw new RuntimeException('Invalid question.');
            }
        }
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
            if (! preg_match('/^(CVE|GHSA)-[a-zA-Z0-9-]+$/D', $id) || ! str_starts_with($item['source'], 'https://') || ! filter_var($item['source'], FILTER_VALIDATE_URL) || empty($item['steps']['PATCH'])) {
                throw new RuntimeException('Invalid advisory.');
            }
            foreach ($item['steps'] as $step => $question) {
                if (! preg_match('/^[A-Z0-9_]+$/D', $step) || ! is_string($question)) {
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
        $pack = $this->unpack($envelope);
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
