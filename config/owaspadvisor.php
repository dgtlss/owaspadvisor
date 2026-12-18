<?php

return [
    'schema' => 2,
    'profile' => 'web',
    'profiles' => [
        'web' => ['application', 'privacy'],
        'api' => ['application', 'privacy', 'api'],
        'saas' => ['application', 'privacy', 'tenancy'],
        'filament' => ['application', 'privacy', 'administration'],
        'commerce' => ['application', 'privacy', 'commerce'],
        'custom' => ['application'],
    ],
    'assessment' => [
        'directory' => storage_path('app/private/owaspadvisor'),
        'level' => 1,
        'valid_days' => 90,
        'warden' => null,
        'max_age_hours' => 24,
        'tests' => [],
        'knowledge_source' => null,
        'public_key' => null,
    ],
    'checks' => [
        'configuration' => ['enabled' => true],
        'cryptography' => ['enabled' => true],
        'design' => ['enabled' => true],
        'authentication' => [
            'enabled' => true,
            'session_timeout' => 120,
            'password_requirements' => ['min_length' => 12, 'require_numbers' => true, 'require_symbols' => true, 'require_mixed_case' => true],
        ],
        'logging' => ['enabled' => true, 'log_retention_days' => 30],
        'headers' => [
            'enabled' => true,
            'recommended' => [
                'X-Content-Type-Options' => 'nosniff',
                'Content-Security-Policy' => null,
                'Strict-Transport-Security' => null,
            ],
        ],
    ],
    // A snapshot supplied by the application, for example from a response test.
    'observed_headers' => [],
    'rules' => [],
    'custom_checks' => [],
    'ignore' => [],
    'baseline' => base_path('owasp-baseline.json'),
    'reporting' => [
        'output_format' => 'console',
        'store_reports' => false,
        'report_path' => storage_path('security-reports'),
        'brand' => null,
        'fail_on' => null,
        'min_score' => null,
        'notify_on_high_risk' => false,
        'notification_channels' => ['mail'],
        'mail' => env('OWASP_MAIL'),
        'slack' => env('OWASP_SLACK_WEBHOOK'),
        'discord' => env('OWASP_DISCORD_WEBHOOK'),
        'teams' => env('OWASP_TEAMS_WEBHOOK'),
        'notification' => null,
    ],
];
