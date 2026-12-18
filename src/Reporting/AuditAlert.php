<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

final class AuditAlert extends Notification
{
    public function __construct(public string $summary) {}

    public function via(object $recipient): array
    {
        return ['mail'];
    }

    public function toMail(object $recipient): MailMessage
    {
        return (new MailMessage)->subject('OWASP Advisor findings')->line($this->summary);
    }
}
