<?php

namespace Dgtlss\OWASPAdvisor\Reporting;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;

final class Alerts
{
    public function send(array $report): void
    {
        $settings = config('owaspadvisor.reporting');
        $count = 0;
        foreach ($report['findings'] as $row) {
            if ($row['new'] && ! $row['suppressed'] && in_array($row['severity'], ['critical', 'high']) && (! isset($report['comparison']) || in_array($row['fingerprint'], $report['comparison']['introduced'], true))) {
                $count++;
            }
        }
        if (! $count) {
            return;
        }
        $text = "OWASP Advisor recorded $count new high or critical findings in {$report['application']} ({$report['environment']}).";
        if (! $settings['notification_channels']) {
            throw new \InvalidArgumentException('No delivery channels.');
        }
        foreach ($settings['notification_channels'] as $channel) {
            $target = $settings[$channel] ?? null;
            if ($channel === 'mail' && $target) {
                $class = $settings['notification'] ?? AuditAlert::class;
                Notification::route('mail', $target)->notify(new $class($text));

                continue;
            }
            if (! in_array($channel, ['slack', 'discord', 'teams'], true) || ! is_string($target) || ! str_starts_with($target, 'https://')) {
                throw new \InvalidArgumentException('Check notification settings.');
            }
            if (! Http::withoutRedirecting()->timeout(8)->post($target, [$channel === 'discord' ? 'content' : 'text' => $text])->successful()) {
                throw new \RuntimeException('Delivery failed.');
            }
        }
    }
}
