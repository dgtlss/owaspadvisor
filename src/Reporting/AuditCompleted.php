<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

final readonly class AuditCompleted
{
    public function __construct(public array $report) {}
}
