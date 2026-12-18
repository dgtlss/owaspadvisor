<?php

namespace Dgtlss\OWASPAdvisor\Assessment;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Support\Facades\File;
use RuntimeException;

final class Files
{
    public function __construct(private History $history) {}

    public function root(): string
    {
        return config('owaspadvisor.assessment.directory');
    }

    public function path(string $name): string
    {
        $scope = hash('sha256', json_encode([config('app.name'), app()->environment(), config('owaspadvisor.profile')], JSON_THROW_ON_ERROR));

        return $this->root()."/$scope/$name.json";
    }

    public function json(string $path): array
    {
        $value = json_decode($this->read($path), true, 40, JSON_THROW_ON_ERROR);
        if (! is_array($value)) {
            throw new RuntimeException('Expected an object.');
        }

        return $value;
    }

    public function read(string $path): string
    {
        if (str_contains($path, '://') || ! is_file($path) || filesize($path) > 16777216) {
            throw new RuntimeException('Missing or oversized local artifact.');
        }
        $data = File::get($path);
        if (strlen($data) > 16777216) {
            throw new RuntimeException('Oversized artifact.');
        }

        return $data;
    }

    public function change(string $path, callable $update): void
    {
        File::ensureDirectoryExists(dirname($path), 0700);
        $stream = fopen($path.'.lock', 'c');
        if (! $stream || ! flock($stream, LOCK_EX)) {
            throw new RuntimeException('Cannot lock evidence.');
        }
        try {
            clearstatcache(true, $path);
            $next = $update(is_file($path) ? $this->json($path) : []);
            $this->history->write($path, json_encode($next, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT));
        } finally {
            fclose($stream);
        }
    }
}
