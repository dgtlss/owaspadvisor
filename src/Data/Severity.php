<?php

namespace Dgtlss\OWASPAdvisor\Data;

enum Severity: string
{
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';

    public function weight(): int
    {
        return match ($this) {
            self::Low => 1,self::Medium => 3,self::High => 6,self::Critical => 10
        };
    }
}
