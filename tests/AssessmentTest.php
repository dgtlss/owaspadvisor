<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\Assessment\Advisories;
use Dgtlss\OWASPAdvisor\Assessment\Assessment;
use Dgtlss\OWASPAdvisor\Assessment\Knowledge;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;

final class AssessmentTest extends TestCase
{
    private function commandData(string $command): array
    {
        $code = Artisan::call('owasp:'.$command.(str_starts_with($command, 'audit ') ? '' : ' --json'));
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
        $this->assertCount(count(app(Knowledge::class)->active()['advisories']), $this->commandData('advisories --pending')['items']);
        foreach (['PATCH', 'REVIEW', 'TEST'] as $step) {
            $this->commandData("review $id.$step --owner=Alex --evidence=TKT-1 --status=verified");
        }
        $this->assertSame('resolved', $this->commandData("advisories $id --resolved")['items'][$id]['status']);
        $this->assertSame(2, Artisan::call('owasp:advisories --pending --resolved'));
    }

    public function test_catalogue_has_unique_identifiers_and_specific_verification_steps(): void
    {
        Http::preventStrayRequests();
        $pack = app(Knowledge::class)->active();
        $packages = $references = $tests = [];
        foreach ($pack['advisories'] as $id => $item) {
            $this->assertArrayHasKey('REVIEW', $item['steps']);
            $this->assertArrayHasKey('PATCH', $item['steps']);
            $tests[] = $item['steps']['TEST'] ?? $item['steps']['LINKS'];
            $this->assertSame([], array_intersect(['affectedVersions', 'severity', 'versions'], array_keys($item)));
            $this->assertContains(parse_url($item['source'], PHP_URL_HOST), ['github.com', 'symfony.com']);
            $this->assertContains(strtolower(basename($item['source'])), array_map('strtolower', [$id, ...$item['aliases']]));
            $packages = [...$packages, ...Advisories::packages($item)];
            foreach (Advisories::references($id, $item) as $reference) {
                $references[] = strtoupper($reference);
            }
        }
        $this->assertCount(count($pack['advisories']), array_unique($tests));
        $this->assertGreaterThan(40, count(array_unique($packages)));
        $this->assertCount(count($references), array_unique($references));
        $this->assertArrayNotHasKey('CVE-2021-43617', $pack['advisories']);
        $queue = json_decode(File::get(__DIR__.'/../tools/catalogue/review.json'), true);
        foreach (array_keys($queue) as $ref) {
            $this->assertNotContains(strtoupper($ref), $references);
        }
    }

    public function test_offline_search_aliases_and_evidence_scope(): void
    {
        Http::preventStrayRequests();
        $before = $this->commandData('audit --format=json');
        $this->assertSame([], $before['assessment']['advisories']);
        $this->assertSame(count(app(Knowledge::class)->active()['advisories']), $before['assessment']['catalogue_total']);
        $id = 'CVE-2026-48067';
        $this->assertSame([$id], array_keys($this->commandData('advisories --category=a01 --package=Filament/Tables --search=association')['items']));
        $this->assertSame([$id], array_keys($this->commandData('advisories ghsa-7q3w-xqjw-g3cr')['items']));
        $this->assertSame([], $this->commandData('advisories --package=filament/actions --search=no-such-guide')['items']);
        $this->assertSame(2, Artisan::call('owasp:advisories --linked'));
        $this->assertSame(2, Artisan::call('owasp:advisories CVE-2000-0000'));
        $this->assertSame(0, Artisan::call('owasp:advisories pksa-w941-zhwq-2wbm'));
        $this->assertStringContainsString("$id.TEST", Artisan::output());
        $this->commandData('review pksa-w941-zhwq-2wbm.test --owner=Alex --evidence=TKT-5 --status=verified');
        $tracked = $this->commandData('advisories --tracked')['items'];
        $this->assertSame([$id], array_keys($tracked));
        $this->assertSame('manual', $tracked[$id]['steps']["$id.TEST"]['status']);
        config(['owaspadvisor.assessment.tests' => ['CVE-2025-54068.TEST' => ['Example::testComponent']]]);
        $after = $this->commandData('audit --format=json');
        $this->assertCount(2, $after['assessment']['advisories']);
        $this->assertSame('missing', $after['assessment']['advisories']['CVE-2025-54068']['steps']['CVE-2025-54068.TEST']['test']);
        $this->assertSame($before['score'], $after['score']);
        $this->assertSame($before['assessment']['maturity'], $after['assessment']['maturity']);
        $this->assertSame(['CVE-2025-54068'], array_keys($this->commandData('advisories --tracked --profile=saas')['items']));
    }

    public function test_package_specific_warden_ids_link_once_and_keep_completed_reviews_open(): void
    {
        $id = 'CVE-2026-48067';
        $finding = fn ($key, $package, $ref) => [
            'id' => 'composer.advisory.'.strtolower($ref),
            'fingerprint' => hash('sha256', $key),
            'package' => $package,
            'title' => 'Vendor notice',
            'severity' => 'high',
        ];
        $rows = [
            $finding('one', 'filament/tables', 'PKSA-w941-zhwq-2wbm'),
            $finding('two', 'filament/actions', 'PKSA-ndkp-2znf-9m7c') + ['reference' => $id],
            $finding('other package', 'filament/actions', 'PKSA-w941-zhwq-2wbm'),
            $finding('unknown', 'other/package', $id),
        ];
        $file = base_path('warden.json');
        File::put($file, json_encode([
            'schema_version' => '2.1.0',
            'run' => ['profile' => 'production', 'scope' => 'production', 'status' => 'completed', 'scanned_at' => now()->toIso8601String()],
            'audits' => [['id' => 'composer', 'status' => 'completed']],
            'errors' => [],
            'findings' => $rows,
        ]));
        foreach (['PATCH', 'TEST', 'REVIEW'] as $step) {
            $this->commandData("review $id.$step --owner=Alex --evidence=TKT-1 --status=verified");
        }
        $items = $this->commandData('advisories --linked --pending --warden='.$file)['items'];
        $this->assertSame([$id], array_keys($items));
        $this->assertSame([$rows[0]['fingerprint'], $rows[1]['fingerprint']], $items[$id]['linked']);
        $this->assertSame('pending', $items[$id]['status']);
        $this->assertSame('resolved', $this->commandData("advisories $id")['items'][$id]['status']);
        $this->assertSame(0, Artisan::call('owasp:audit --format=html --warden='.$file));
        $html = Artisan::output();
        $this->assertStringContainsString('Record association scopes', $html);
        $this->assertStringContainsString('OWASP Advisor checklist', $html);
        $this->assertStringContainsString('OWASP Cheat Sheet', $html);
        $this->assertStringNotContainsString('Passport machine credentials', $html);
    }

    public function test_snapshot_provenance_and_offline_reviewed_filter(): void
    {
        Http::preventStrayRequests();
        $pack = app(Knowledge::class)->active();
        $sections = array_column(array_map(fn ($line) => str_getcsv($line, ',', '"', ''), file(__DIR__.'/../resources/knowledge/asvs.csv')), 2);
        foreach ($pack['advisories'] as $entry) {
            $this->assertContains($entry['verification']['section'], $sections);
            $this->assertSame('OWASP Advisor', $entry['verification']['author']);
            $this->assertNotEmpty($entry['publications']);
        }
        $reviewed = $this->commandData('advisories --reviewed');
        $this->assertSame($pack['synced_at'], $reviewed['synced_at']);
        $this->assertArrayHasKey('CVE-2025-54068', $reviewed['items']);
        foreach ($reviewed['items'] as $item) {
            $verified = [];
            foreach ($item['publications'] as $source) {
                if ($source['provider'] === 'github-reviewed') {
                    $this->assertNotEmpty($source['reviewed_at']);
                    $verified = [...$verified, ...$source['packages']];
                }
            }
            $this->assertSame([], array_diff(Advisories::packages($item), $verified));
        }
        $this->assertSame(0, Artisan::call('owasp:advisories CVE-2025-54068'));
        $text = Artisan::output();
        $this->assertStringContainsString('GitHub-reviewed', $text);
        $this->assertStringContainsString('OWASP Advisor checklist', $text);
        $this->assertStringContainsString('https://cheatsheetseries.owasp.org/', $text);
    }

    public function test_source_metadata_does_not_change_evidence_but_checklist_changes_do(): void
    {
        $pack = app(Knowledge::class)->active();
        $id = 'CVE-2025-54068';
        $revision = fn ($data) => app(Assessment::class)->definitions($data)[$id.'.PATCH']['revision'];
        $original = $revision($pack);
        $pack['advisories'][$id]['publications'][0]['updated_at'] = '2030-01-01T00:00:00Z';
        unset($pack['advisories'][$id]['packagist']);
        $this->assertSame($original, $revision($pack));
        $pack['advisories'][$id]['steps']['TEST'] = 'Updated verification';
        $this->assertNotSame($original, $revision($pack));
    }

    public function test_even_valid_signatures_cannot_introduce_unsupported_provenance(): void
    {
        $key = sodium_crypto_sign_keypair();
        config(['owaspadvisor.assessment.public_key' => base64_encode(sodium_crypto_sign_publickey($key))]);
        $pack = app(Knowledge::class)->active();
        $path = base_path('unsupported.json');
        foreach (['url' => 'https://example.org/not-a-source', 'provider' => 'unreviewed', 'packages' => ['unknown/package'], 'reviewed_at' => null, 'ghsa' => 'GHSA-aaaa-bbbb-cccc'] as $field => $bad) {
            $copy = $pack;
            $copy['advisories']['CVE-2025-54068']['publications'][0][$field] = $bad;
            $data = json_encode($copy);
            File::put($path, json_encode([
                'payload' => base64_encode($data),
                'signature' => base64_encode(sodium_crypto_sign_detached($data, sodium_crypto_sign_secretkey($key))),
            ]));
            $this->assertSame(2, Artisan::call('owasp:update --check --file='.$path), $field);
        }
    }

    public function test_signed_guidance_dry_run_tamper_and_rollback(): void
    {
        $key = sodium_crypto_sign_keypair();
        config(['owaspadvisor.assessment.public_key' => base64_encode(sodium_crypto_sign_publickey($key))]);
        $knowledge = app(Knowledge::class);
        $pack = $knowledge->active();
        $originalVersion = $pack['version'];
        $pack['version'] = '99.0.0';
        $pack['questions']['AUTH-1'][3] = 'Updated requirement';
        $this->commandData('review AUTH-1 --owner=Alex --evidence=TKT-1 --status=verified');
        $invalid = $pack;
        $invalid['advisories']['CVE-2025-54068']['aliases'][] = 'ghsa-584h-q53v-xhgf';
        $payload = json_encode($invalid);
        $bad = base_path('duplicate.json');
        File::put($bad, json_encode([
            'payload' => base64_encode($payload),
            'signature' => base64_encode(sodium_crypto_sign_detached($payload, sodium_crypto_sign_secretkey($key))),
        ]));
        $this->assertSame(2, Artisan::call('owasp:update --file='.$bad));
        $this->assertStringContainsString('duplicate advisory reference', Artisan::output());
        $data = json_encode($pack);
        $signature = sodium_crypto_sign_detached($data, sodium_crypto_sign_secretkey($key));
        $file = base_path('signed.json');
        $cli = 'owasp:update --file='.$file;
        File::put($file, json_encode(['payload' => base64_encode($data.' '), 'signature' => base64_encode($signature)]));
        $this->assertSame(2, Artisan::call($cli));
        File::put($file, json_encode(['payload' => base64_encode($data), 'signature' => base64_encode($signature)]));
        $this->assertSame(0, Artisan::call($cli.' --check'));
        $this->assertSame($originalVersion, $knowledge->active()['version']);
        $this->assertSame(0, Artisan::call($cli));
        $this->assertSame($pack['version'], $knowledge->active()['version']);
        $this->assertSame('changed', $this->commandData('review AUTH-1 --list')['AUTH-1']['status']);
        $this->assertSame(0, Artisan::call('owasp:update --rollback'));
        $this->assertSame($originalVersion, $knowledge->active()['version']);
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
