<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Illuminate\Console\Command;

use function Laravel\Prompts\confirm;

class OWASPInfoCommand extends Command
{
    protected $signature = 'owasp:info';

    protected $description = 'Display information about the OWASP Advisor tool';

    public function handle()
    {
        $this->info('OWASP Top 10 Security Risks (2025)');
        $this->newLine();

        $categories = [
            'A01' => [
                'name' => 'Broken Access Control',
                'description' => 'Check that users can access only the records and actions they are allowed to use. Review routes, policies and outbound destinations.',
            ],
            'A02' => [
                'name' => 'Security Misconfiguration',
                'description' => 'Review debug output, response headers, proxy trust and cached settings for the deployed environment.',
            ],
            'A03' => [
                'name' => 'Software Supply Chain Failures',
                'description' => 'Review dependencies and the systems used to build and distribute the application.',
            ],
            'A04' => [
                'name' => 'Cryptographic Failures',
                'description' => 'Check how keys, sensitive data, password hashes and transport settings are managed.',
            ],
            'A05' => [
                'name' => 'Injection',
                'description' => 'Keep untrusted data separate from instructions in queries and templates.',
            ],
            'A06' => [
                'name' => 'Insecure Design',
                'description' => 'Identify trust boundaries and failure scenarios before implementing business rules.',
            ],
            'A07' => [
                'name' => 'Authentication Failures',
                'description' => 'Review sign-in, recovery, session lifetime and rate limits.',
            ],
            'A08' => [
                'name' => 'Software or Data Integrity Failures',
                'description' => 'Verify the source and integrity of application changes and updates.',
            ],
            'A09' => [
                'name' => 'Security Logging & Alerting Failures',
                'description' => 'Decide which events require investigation and test the complete delivery path.',
            ],
            'A10' => [
                'name' => 'Mishandling of Exceptional Conditions',
                'description' => 'Check how the application handles exceptions, timeouts and partial failures.',
            ],
        ];

        foreach ($categories as $code => $data) {
            $this->line($code.'  '.$data['name']);
            $this->line($data['description']);
            $this->newLine();
        }

        $this->info('Read more at https://owasp.org/Top10/2025/');
        if ($this->input->isInteractive() && confirm('Run the security audit now?', default: false)) {
            return $this->call('owasp:audit');
        }
        $this->info('Run php artisan owasp:audit to review this application.');

        return 0;
    }
}
