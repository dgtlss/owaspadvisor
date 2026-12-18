<?php

namespace Dgtlss\OWASPAdvisor\Data;

enum Status: string
{
    case Pass = 'pass';
    case Fail = 'fail';
    case Warning = 'warning';
    case Skipped = 'skipped';
    case Unknown = 'unknown';
    case Error = 'error';

    public function issue(): bool
    {
        return $this === self::Fail || $this === self::Warning;
    }
}
