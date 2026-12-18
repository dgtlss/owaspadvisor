<?php

namespace Dgtlss\OWASPAdvisor\Data;

final readonly class Finding
{
    public function __construct(
        public Status $status,
        public string $message,
        public ?string $path = null,
        public ?int $line = null,
        public string $subject = ''
    ) {}

    public static function review(string $message, ?string $path = null, ?int $line = null, string $subject = ''): self
    {
        return new self(Status::Warning, $message, $path, $line, $subject);
    }
}
