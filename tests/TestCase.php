<?php

namespace Dgtlss\OWASPAdvisor\Tests;

use Dgtlss\OWASPAdvisor\OWASPAdvisor;
use Dgtlss\OWASPAdvisor\OWASPAdvisorServiceProvider;
use Illuminate\Support\Facades\File;

abstract class TestCase extends \Orchestra\Testbench\TestCase
{
    protected OWASPAdvisor $advisor;

    protected string $root;

    protected function getPackageProviders($app)
    {
        return [OWASPAdvisorServiceProvider::class];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = sys_get_temp_dir().'/owasp-'.bin2hex(random_bytes(8));
        File::ensureDirectoryExists($this->root.'/app');
        File::ensureDirectoryExists($this->root.'/config');
        $this->app->setBasePath($this->root);
        $this->app->useConfigPath($this->root.'/config');
        $this->app->useEnvironmentPath($this->root);
        $this->app->useStoragePath($this->root.'/storage');
        $this->app['env'] = 'production';
        config([
            'owaspadvisor.baseline' => $this->root.'/baseline.json',
            'owaspadvisor.reporting.report_path' => $this->root.'/reports',
            'app.key' => str_repeat('x', 32),
            'app.debug' => true,
            'hashing.driver' => 'bcrypt',
            'hashing.bcrypt.rounds' => 4,
            'owaspadvisor.assessment.directory' => $this->root.'/evidence',
        ]);
        File::put(base_path('composer.json'), '{"require":{}}');
        $this->advisor = app(OWASPAdvisor::class);
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->root);
        parent::tearDown();
    }

    protected function findingFor(string $id): array
    {
        return $this->advisor->runSecurityAudit([$id])['findings'][0];
    }

    protected function check(string $id, string $expected): void
    {
        $row = $this->findingFor($id);
        $this->assertSame($expected, $row['status'], $id.' '.$row['message']);
    }
}
