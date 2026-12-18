<?php

namespace Dgtlss\OWASPAdvisor\Data;

use Closure;

final readonly class Rule
{
    public const CATEGORIES = [
        'A01' => 'access_control',
        'A02' => 'configuration',
        'A03' => 'supply_chain',
        'A04' => 'cryptography',
        'A05' => 'injection',
        'A06' => 'design',
        'A07' => 'authentication',
        'A08' => 'integrity',
        'A09' => 'logging',
        'A10' => 'exception_handling',
    ];

    /** @param Closure(): (bool|Finding|array|null) $evaluate */
    public function __construct(
        public string $id,
        public string $category,
        public Severity $severity,
        public string $title,
        public string $risk,
        public string $fix,
        public Closure $evaluate,
        public ?string $path = null,
        public string $docs = 'configuration',
        public ?string $flag = null
    ) {
        if (! isset(self::CATEGORIES[$category]) || ! preg_match('/^[A-Z][A-Z0-9]*-[0-9]+$/D', $id)) {
            throw new \InvalidArgumentException('Invalid rule metadata');
        }
    }

    public function metadata(): array
    {
        return [
            'id' => $this->id,
            'category' => $this->category,
            'severity' => $this->severity->value,
            'title' => $this->title,
            'risk' => $this->risk,
            'fix' => $this->fix,
            'automatic' => $this->id === 'OA-0021',
            'references' => ['https://owasp.org/Top10/2025/', 'https://laravel.com/docs/'.(int) app()->version().'.x/'.$this->docs],
        ];
    }

    public function check(): array
    {
        try {
            $result = ($this->evaluate)();
            if (is_bool($result)) {
                return [new Finding($result ? Status::Pass : Status::Fail, $result ? 'Policy met.' : $this->risk)];
            }
            if ($result === null) {
                return [new Finding(Status::Unknown, 'Insufficient evidence.')];
            }
            if ($result instanceof Finding) {
                return [$result];
            }
            $result = array_values($result);
            foreach ($result as $item) {
                if (! $item instanceof Finding) {
                    throw new \UnexpectedValueException;
                }
            }

            return $result ?: [new Finding(Status::Pass, 'No matching issues observed.')];
        } catch (\Throwable $e) {
            return [new Finding(Status::Error, 'Check could not complete ('.class_basename($e).').')];
        }
    }
}
