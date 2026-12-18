<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Assessment\Knowledge;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;

final class AssessmentTest extends TestCase
{
    private function commandData(string $command): array
    {
        $code = Artisan::call('owasp:'.$command.' --json');
        $this->assertSame(0, $code);

        return json_decode(Artisan::output(), true, 512, JSON_THROW_ON_ERROR);
    }

    public function test_offline_levels_and_scope(): void
    {
        Http::preventStrayRequests();
        foreach ([1 => 70, 2 => 253, 3 => 345] as $level => $count) {
            $result = $this->commandData("asvs --level=$level");
            $this->assertCount($count, $result['requirements']);
            $this->assertSame(['awaiting' => $count], $result['summary']['statuses']);
        }
        $this->assertSame(2, Artisan::call('owasp:asvs --level=9'));
        $this->assertSame(0, Artisan::call('owasp:audit --profile=saas --format=json'));
        $r = json_decode(Artisan::output(), true);
        $this->assertNull($r['assessment']['warden']);
        $this->assertCount(10, $r['assessment']['top10']);
        $this->assertSame(8, $r['assessment']['coverage']['Tenant isolation']['total']);
        $this->assertSame('web', config('owaspadvisor.profile'));
        $this->assertCount(8, $this->commandData('review --area=privacy --list'));
        $this->assertSame(2, Artisan::call('owasp:review --area=tenancy --list'));
    }

    public function test_review_expiry_and_separation(): void
    {
        $this->travelTo(now()->startOfDay());
        $review = $this->commandData('review AUTH-1 --status=verified --owner=Alex --evidence=TKT-1 --days=1');
        $this->assertSame('manual', $review['AUTH-1']['status']);
        $this->assertSame(2, Artisan::call('owasp:review AUTH-1 --status=verified --no-interaction'));
        $this->assertSame(2, Artisan::call('owasp:review AUTH-1 --owner=test --evidence=test --status=failed --due=2025-02-31 --no-interaction'));
        config(['owaspadvisor.profile' => 'saas']);
        $this->assertSame('awaiting', $this->commandData('review AUTH-1 --list')['AUTH-1']['status']);
        config(['owaspadvisor.profile' => 'web']);
        $this->travel(2)->days();
        $this->assertSame('expired', $this->commandData('review AUTH-1 --list')['AUTH-1']['status']);
        $this->travelBack();
    }

    public function test_real_junit_mapping_and_failure_precedence(): void
    {
        $path = base_path('tests.xml');
        $id = array_key_first(app(Knowledge::class)->requirements(1));
        config(['owaspadvisor.assessment.tests' => [
            $id => ['Suite::test_ok'],
            'AUTH-1' => ['Suite::test_ok', 'Suite::test_other'],
            'DATA-1' => ['Suite::missing'],
        ]]);
        $this->commandData('review AUTH-1 --status=verified --owner=Alex --evidence=TKT-1');
        foreach (['<failure/>' => 'failed', '<skipped/>' => 'incomplete', '' => 'passed'] as $tag => $expected) {
            File::put($path, '<testsuites><testsuite><testcase class="Suite" name="test_ok" assertions="1"/><testcase classname="Suite" name="test_other">'.$tag.'</testcase></testsuite></testsuites>');
            $data = $this->commandData('coverage --junit='.$path);
            $this->assertSame('passed', $data['tests'][$id]);
            $this->assertSame('incomplete', $data['tests']['DATA-1']);
            $this->assertSame($expected, $data['tests']['AUTH-1']);
            $this->assertSame('automatic', $this->commandData('asvs')['requirements'][$id]['status']);
            if ($tag === '<failure/>') {
                $this->assertSame('failed', $this->commandData('review AUTH-1 --list')['AUTH-1']['status']);
            }
        }
        config(['owaspadvisor.assessment.tests.AUTH-1' => ['Different::test_case']]);
        $this->assertSame('changed', $this->commandData('coverage')['tests']['AUTH-1']);
        File::put($path, '<!DOCTYPE testsuite><testsuite/>');
        $this->assertSame(2, Artisan::call('owasp:coverage --junit='.$path));
    }

    public function test_warden_is_optional_deduplicated_and_not_a_second_gate(): void
    {
        $row = [
            'id' => 'composer.advisory.test',
            'fingerprint' => str_repeat('f', 64),
            'title' => 'Livewire update',
            'severity' => 'critical',
            'package' => 'livewire/livewire',
            'reference' => 'https://github.com/advisories/GHSA-29cq-5w36-x7w3',
            'metadata' => ['private' => 'secret-meta'],
        ];
        $warden = [
            'schema_version' => '2.1.0',
            'run' => [
                'profile' => 'production',
                'scope' => 'production',
                'status' => 'completed',
                'scanned_at' => now()->toIso8601String(),
            ],
            'audits' => [['id' => 'composer', 'status' => 'completed', 'errors' => []]],
            'errors' => [],
            'findings' => [$row, $row],
        ];
        $file = base_path('warden.json');
        File::put($file, json_encode($warden));
        $command = 'owasp:audit --only=OA-0043 --fail-on=critical --format=json --warden='.$file;
        $this->assertSame(0, Artisan::call($command));
        $json = Artisan::output();
        $this->assertStringNotContainsString('secret-meta', $json);
        $data = json_decode($json, true);
        $this->assertSame(0, $data['severity']['critical']);
        $import = $data['assessment']['warden'];
        $this->assertCount(1, $import['findings']);
        $this->assertSame('A03', $import['findings'][0]['category']);
        $this->assertSame([$row['fingerprint']], $data['assessment']['advisories']['CVE-2025-54068']['linked']);
        $warden['schema_version'] = 'warden.partial.v1';
        $warden['run']['scanned_at'] = '2020-01-02T00:00:00Z';
        $warden['errors'] = [['code' => 'failed']];
        File::put($file, json_encode($warden));
        $this->assertSame(0, Artisan::call($command));
        $this->assertCount(3, json_decode(Artisan::output(), true)['assessment']['warden']['limitations']);
        File::put($file, '{}');
        $this->assertSame(2, Artisan::call($command));
    }

    public function test_advisory_checklist_requires_all_steps(): void
    {
        $id = 'CVE-2025-54068';
        $this->assertCount(2, $this->commandData('advisories --pending')['items']);
        foreach (['PATCH', 'REVIEW', 'TEST'] as $step) {
            $this->commandData("review $id.$step --owner=Alex --evidence=TKT-1 --status=verified");
        }
        $this->assertSame('resolved', $this->commandData("advisories $id --resolved")['items'][$id]['status']);
        $this->assertSame(2, Artisan::call('owasp:advisories --pending --resolved'));
    }

    public function test_signed_guidance_dry_run_tamper_and_rollback(): void
    {
        $key = sodium_crypto_sign_keypair();
        config(['owaspadvisor.assessment.public_key' => base64_encode(sodium_crypto_sign_publickey($key))]);
        $knowledge = app(Knowledge::class);
        $pack = $knowledge->active();
        $pack['version'] = '1.0.1';
        $pack['questions']['AUTH-1'][3] = 'Updated requirement';
        $this->commandData('review AUTH-1 --owner=Alex --evidence=TKT-1 --status=verified');
        $data = json_encode($pack);
        $signature = sodium_crypto_sign_detached($data, sodium_crypto_sign_secretkey($key));
        $file = base_path('signed.json');
        $cli = 'owasp:update --file='.$file;
        File::put($file, json_encode(['payload' => base64_encode($data.' '), 'signature' => base64_encode($signature)]));
        $this->assertSame(2, Artisan::call($cli));
        File::put($file, json_encode(['payload' => base64_encode($data), 'signature' => base64_encode($signature)]));
        $this->assertSame(0, Artisan::call($cli.' --check'));
        $this->assertSame('1.0.0', $knowledge->active()['version']);
        $this->assertSame(0, Artisan::call($cli));
        $this->assertSame('1.0.1', $knowledge->active()['version']);
        $this->assertSame('changed', $this->commandData('review AUTH-1 --list')['AUTH-1']['status']);
        $this->assertSame(0, Artisan::call('owasp:update --rollback'));
        $this->assertSame('1.0.0', $knowledge->active()['version']);
        $this->assertSame(2, Artisan::call($cli));
    }

    public function test_reports_are_snapshot_based_and_private_by_default_for_clients(): void
    {
        $this->commandData('review AUTH-1 --status=failed --owner=Alex --evidence=secret-ref --due=2030-01-01');
        $this->assertSame(0, Artisan::call('owasp:audit --save'));
        $this->assertSame(0, Artisan::call('owasp:report --audience=client --sign-off=Reviewer'));
        $html = Artisan::output();
        $this->assertStringContainsString('Alex', $html);
        $this->assertStringContainsString('2030-01-01', $html);
        $this->assertStringNotContainsString('secret-ref', $html);
        $this->assertSame(0, Artisan::call('owasp:report --audience=executive'));
        $html = Artisan::output();
        $this->assertStringContainsString('Reviewer', $html);
        $this->assertStringNotContainsString('Alex', $html);
        $this->assertStringNotContainsString('secret-ref', $html);
        $this->assertSame(0, Artisan::call('owasp:report --audience=developer'));
        $this->assertStringContainsString('secret-ref', Artisan::output());
        $this->assertSame(2, Artisan::call('owasp:report --audience=client --format=sarif'));
    }
}
