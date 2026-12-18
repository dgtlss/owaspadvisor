<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Reporting\AuditAlert;
use Dgtlss\OWASPAdvisor\Reporting\AuditCompleted;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;

final class CommandsTest extends TestCase
{
    public function test_discovery_install_and_explanations(): void
    {
        $this->assertSame($this->advisor, app('owaspadvisor'));
        $this->artisan('owasp:doctor')->assertSuccessful();
        $this->artisan('owasp:install --profile=api')->assertSuccessful();
        $this->assertSame('api', (require config_path('owaspadvisor.php'))['profile']);
        $this->artisan('owasp:install --profile=web')->assertExitCode(1);
        $this->artisan('owasp:explain OA-0021')->expectsOutputToContain('APP_DEBUG')->assertSuccessful();
    }

    public function test_formats_and_gates(): void
    {
        $this->assertSame(1, Artisan::call('owasp:audit --ci --only=OA-0021 --format=json'));
        $report = json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame(0, $report['score']);
        $this->assertSame(1, Artisan::call('owasp:audit --min-score=90 --only=OA-0021 --format=sarif'));
        $this->assertSame('OA-0021', json_decode(Artisan::output(), true)['runs'][0]['results'][0]['ruleId']);
        $this->assertSame(0, Artisan::call('owasp:audit --only=OA-0021 --format=junit'));
        $this->assertSame('1', (string) simplexml_load_string(Artisan::output())['failures']);
        foreach (['--format=no', '--only=bad', '--min-score=101', '--fail-on=bad', '--new-only'] as $flag) {
            $this->assertSame(2, Artisan::call('owasp:audit '.$flag));
        }
    }

    public function test_save_compare_and_html_escaping(): void
    {
        config(['app.name' => '<script>bad()</script>']);
        $this->assertSame(0, Artisan::call('owasp:audit --save --only=OA-0021 --format=html'));
        $this->assertStringContainsString('&lt;script&gt;', Artisan::output());
        config(['app.debug' => false]);
        $this->assertSame(0, Artisan::call('owasp:audit --save --only=OA-0021 --format=json'));
        $this->assertSame(100, json_decode(Artisan::output(), true)['comparison']['delta']);
        $this->assertSame(0, Artisan::call('owasp:compare'));
        $this->assertCount(1, json_decode(Artisan::output(), true)['resolved']);
        $this->artisan('owasp:history')->assertSuccessful();
        $this->artisan('owasp:report --save')->assertSuccessful();
        $this->assertCount(4, File::files($this->root.'/reports'));
    }

    public function test_baseline_and_expiring_suppressions(): void
    {
        config(['owaspadvisor.rules.OA-0034' => false]);
        $this->artisan('owasp:baseline')->assertSuccessful();
        $this->artisan('owasp:baseline')->assertExitCode(1);
        $this->assertSame(0, Artisan::call('owasp:audit --new-only --ci --only=OA-0021 --format=json'));
        $this->assertEmpty(json_decode(Artisan::output(), true)['findings']);
        config(['app.debug' => false]);
        $this->assertCount(1, $this->advisor->runSecurityAudit(['OA-0021'])['resolved']);
        config([
            'app.debug' => true,
            'owaspadvisor.ignore' => [['rule' => 'OA-0021', 'path' => 'config/app.php', 'reason' => 'temporary', 'expires' => '2099-12-31']],
        ]);
        $this->assertSame(0, Artisan::call('owasp:audit --ci --only=OA-0021'));
        config(['owaspadvisor.ignore.0.expires' => '2001-01-01']);
        $this->assertSame(1, Artisan::call('owasp:audit --ci --only=OA-0021'));
        $this->assertStringContainsString('Expired exception', Artisan::output());
    }

    public function test_notifications_are_deduplicated(): void
    {
        Notification::fake();
        Http::fake(['*' => Http::response('ok')]);
        Event::fake([AuditCompleted::class]);
        config([
            'owaspadvisor.reporting.mail' => 'test@example.org',
            'owaspadvisor.reporting.notification_channels' => ['mail', 'slack', 'discord', 'teams'],
        ]);
        foreach (['slack', 'discord', 'teams'] as $channel) {
            config(["owaspadvisor.reporting.$channel" => "https://example.org/$channel"]);
        }
        for ($i = 0; $i < 2; $i++) {
            $this->assertSame(0, Artisan::call('owasp:audit --notify --only=OA-0021'));
        }
        Http::assertSentCount(3);
        Notification::assertSentOnDemand(AuditAlert::class);
        Event::assertDispatchedTimes(AuditCompleted::class, 2);
    }

    public function test_fix_is_explicit_and_reversible(): void
    {
        $path = app()->environmentFilePath();
        $source = "APP_DEBUG=true\nOTHER=example\n";
        File::put($path, $source);
        $this->artisan('owasp:fix --dry-run')->assertSuccessful();
        $this->assertSame($source, File::get($path));
        $this->artisan('owasp:fix')->expectsConfirmation('Back up the environment file and apply this change?', 'yes')->assertSuccessful();
        $this->assertSame("APP_DEBUG=false\nOTHER=example\n", File::get($path));
        $this->assertSame($source, File::get(File::files(storage_path('app/private/owaspadvisor'))[0]));
    }
}
