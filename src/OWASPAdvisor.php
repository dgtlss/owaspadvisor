<?php

namespace Dgtlss\OWASPAdvisor;

use Dgtlss\OWASPAdvisor\Checks\Configuration;
use Dgtlss\OWASPAdvisor\Checks\Dependencies;
use Dgtlss\OWASPAdvisor\Checks\Ecosystem;
use Dgtlss\OWASPAdvisor\Checks\Routes;
use Dgtlss\OWASPAdvisor\Checks\Source;
use Dgtlss\OWASPAdvisor\Data\AuditResult;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Status;
use Illuminate\Support\Str;
use InvalidArgumentException;

final class OWASPAdvisor
{
    private array $services = [Routes::class, Configuration::class, Dependencies::class, Ecosystem::class, Source::class];

    public function register(array $services): void
    {
        $this->services = array_merge($this->services, $services);
    }

    public function rules(): array
    {
        $rules = [];
        foreach (array_merge($this->services, config('owaspadvisor.custom_checks', [])) as $service) {
            foreach (app($service)->rules() as $rule) {
                if (isset($rules[$rule->id])) {
                    throw new InvalidArgumentException('Duplicate rule '.$rule->id);
                }
                $rules[$rule->id] = $rule;
            }
        }

        return $rules;
    }

    public function runSecurityAudit(array $only = [], bool $requireBaseline = false): array
    {
        return $this->audit($only, $requireBaseline)->report();
    }

    public function audit(array $only = [], bool $requireBaseline = false, bool $creating = false): AuditResult
    {
        $rules = $this->rules();
        if (array_diff($only, array_keys(Rule::CATEGORIES), array_keys($rules))) {
            throw new InvalidArgumentException('Unknown category or rule.');
        }
        $baseline = config('owaspadvisor.baseline');
        $known = [];
        if (! $creating && is_file($baseline)) {
            $data = json_decode(file_get_contents($baseline), true, 512, JSON_THROW_ON_ERROR);
            if (($data['schema'] ?? null) !== 2 || ! is_array($data['issues'] ?? null)) {
                throw new InvalidArgumentException('Invalid baseline.');
            }
            $known = $data['issues'];
            foreach ($known as $fingerprint) {
                if (! is_string($fingerprint) || ! preg_match('/^[A-Z][A-Z0-9]*-[0-9]+-[a-f0-9]{64}-[1-9][0-9]*$/D', $fingerprint)) {
                    throw new InvalidArgumentException('Invalid fingerprint.');
                }
            }
        } elseif ($requireBaseline) {
            throw new InvalidArgumentException('Create a baseline first.');
        }
        $lookup = array_fill_keys($known, true);
        $ignores = [];
        $expired = [];
        foreach (config('owaspadvisor.ignore', []) as $ignore) {
            $date = $ignore['expires'] ?? '';
            if (! isset($rules[$ignore['rule'] ?? '']) || ! trim($ignore['reason'] ?? '') || ! preg_match('/^\d{4}-\d{2}-\d{2}$/D', $date) || date('Y-m-d', strtotime($date) ?: 0) !== $date) {
                throw new InvalidArgumentException('Invalid exception. Supply a rule, reason and expiry.');
            }
            if ($date < now()->toDateString()) {
                $expired[] = $ignore;
            } else {
                $ignores[] = $ignore;
            }
        }
        $rows = [];
        $seen = [];
        $complete = [];
        $selected = [];
        foreach ($rules as $rule) {
            $id = $rule->id;
            if ($only && ! in_array($id, $only, true) && ! in_array($rule->category, $only, true)) {
                continue;
            }
            $selected[] = $id;
            $config = 'owaspadvisor.checks.'.Rule::CATEGORIES[$rule->category];
            $enabled = config("$config.enabled", true) && config("owaspadvisor.rules.$id", true) && (! $rule->flag || config("$config.$rule->flag", true)) && ($id !== 'OA-0022' || config('owaspadvisor.checks.headers.enabled', true));
            $items = $enabled ? $rule->check() : [new Finding(Status::Skipped, 'Disabled by policy.')];
            $complete[$id] = true;
            foreach ($items as $item) {
                $path = $item->path ?? $rule->path;
                $status = $item->status;
                if (! $status->issue() && $status !== Status::Pass) {
                    $complete[$id] = false;
                }
                $hash = hash('sha256', json_encode([$id, $path, $item->subject ?: ($item->line ?? ''), $status->value, $rule->severity->value], JSON_THROW_ON_ERROR));
                $key = $id.'-'.$hash.'-'.($seen[$hash] = ($seen[$hash] ?? 0) + 1);
                $suppressed = null;
                if ($status->issue()) {
                    foreach ($ignores as $ignore) {
                        if ($ignore['rule'] === $id && (! isset($ignore['path']) || Str::is($ignore['path'], $path ?? ''))) {
                            $suppressed = $ignore;
                            break;
                        }
                    }
                }
                $rows[] = $rule->metadata() + [
                    'status' => $status->value,
                    'confidence' => match ($status) {
                        Status::Warning => 'review',Status::Fail,Status::Pass => 'high',default => 'unknown'
                    },
                    'message' => $item->message,
                    'path' => $path,
                    'line' => $item->line,
                    'fingerprint' => $key,
                    'suppressed' => $suppressed,
                    'new' => $status->issue() && ! isset($lookup[$key]),
                ];
            }
        }
        $resolved = array_values(array_filter(array_diff($known, array_column($rows, 'fingerprint')), fn ($key) => $complete[implode('-', array_slice(explode('-', $key), 0, 2))] ?? false));
        sort($selected);

        return new AuditResult(
            $rows,
            $resolved,
            $expired,
            hash('sha256', json_encode([app()->environment(), config('owaspadvisor.profile'), $selected], JSON_THROW_ON_ERROR)),
            ! $creating && is_file($baseline)
        );
    }
}
