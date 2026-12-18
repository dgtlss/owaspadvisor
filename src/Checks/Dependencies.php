<?php

namespace Dgtlss\OWASPAdvisor\Checks;

use Composer\InstalledVersions;
use Dgtlss\OWASPAdvisor\Contracts\SecurityCheckService;
use Dgtlss\OWASPAdvisor\Data\Finding;
use Dgtlss\OWASPAdvisor\Data\Rule;
use Dgtlss\OWASPAdvisor\Data\Severity as S;
use Dgtlss\OWASPAdvisor\Data\Status;
use Symfony\Component\Process\Process;

final class Dependencies implements SecurityCheckService
{
    private ?array $report = null;

    private function audit(string $key): array|Finding
    {
        if (! $this->report) {
            if ($file = config('owaspadvisor.composer_audit_file')) {
                $json = file_get_contents($file);
            } else {
                $process = new Process(
                    ['composer', 'audit', '--locked', '--format=json', '--no-plugins', '--no-scripts', '--no-interaction'],
                    base_path(),
                    null,
                    null,
                    45
                );
                $code = $process->run();
                if (! in_array($code, [0, 1, 2, 3], true)) {
                    throw new \RuntimeException;
                }
                $json = $process->getOutput();
            }
            $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            if (! is_array($data['advisories'] ?? null) || (! empty($code) && ! $data['advisories'] && empty($data['abandoned']))) {
                throw new \UnexpectedValueException;
            }
            $this->report = $data;
        }
        if (! isset($this->report[$key])) {
            return new Finding(Status::Unknown, 'Section unavailable.');
        }
        $issues = [];
        foreach ($this->report[$key] as $package => $entries) {
            if ($key === 'abandoned') {
                $issues[] = Finding::review("Abandoned dependency $package", subject: $package);
            } else {
                foreach ($entries as $entry) {
                    $id = $entry['advisoryId'] ?? $entry['cve'] ?? throw new \UnexpectedValueException;
                    $issues[] = new Finding(Status::Fail, "$package • $id", subject: "$package/$id");
                }
            }
        }

        return $issues;
    }

    public function rules(): iterable
    {
        $read = fn ($name) => json_decode(file_get_contents(base_path($name)), true, 512, JSON_THROW_ON_ERROR);
        yield new Rule(
            'OA-0031',
            'A03',
            S::High,
            'Composer advisories',
            'Locked dependencies have reported advisories.',
            'Review composer audit and update affected dependencies.',
            fn () => $this->audit('advisories'),
            'composer.lock',
            'deployment',
            'check_composer_audit'
        );
        yield new Rule(
            'OA-0032',
            'A03',
            S::Medium,
            'Abandoned packages',
            'Unmaintained dependencies may stop receiving fixes.',
            'Review replacements in composer audit.',
            fn () => $this->audit('abandoned'),
            'composer.lock',
            'deployment',
            'check_composer_audit'
        );
        yield new Rule(
            'OA-0033',
            'A03',
            S::High,
            'Dependency lock consistency',
            'Builds can resolve different dependencies.',
            'Commit an up-to-date lock file for the application.',
            function () {
                if (! is_file(base_path('composer.lock'))) {
                    return false;
                }
                $p = new Process(
                    [
                        'composer',
                        'validate',
                        '--no-plugins',
                        '--no-scripts',
                        '--no-interaction',
                        '--no-check-publish',
                        '--check-lock',
                    ],
                    base_path()
                );
                $p->run();

                return $p->isSuccessful() ? true : Finding::review('Composer validation failed. Run composer validate for details.');
            },
            'composer.lock'
        );
        yield new Rule(
            'OA-0034',
            'A03',
            S::Medium,
            'Production development packages',
            'Development tooling may ship to production.',
            'Build a production artifact with composer install --no-dev.',
            function () use ($read) {
                if (! app()->environment('production')) {
                    return new Finding(Status::Skipped, 'Production only.');
                }
                if (! is_file(base_path('composer.lock'))) {
                    return null;
                }
                $issues = [];
                foreach ($read('composer.lock')['packages-dev'] as $package) {
                    if (InstalledVersions::isInstalled($package['name'])) {
                        $issues[] = Finding::review('Installed dev package '.$package['name'], subject: $package['name']);
                    }
                }

                return $issues;
            },
            'composer.lock'
        );
        yield new Rule(
            'OA-0035',
            'A03',
            S::High,
            'Repository transport',
            'Package downloads may use insecure transport.',
            'Use HTTPS repositories and enable secure-http.',
            function () use ($read) {
                $composer = $read('composer.json');
                foreach ($composer['repositories'] ?? [] as $repo) {
                    if (str_starts_with(strtolower($repo['url'] ?? ''), 'http://')) {
                        return false;
                    }
                }

                return ($composer['config']['secure-http'] ?? true) === true;
            },
            'composer.json'
        );
        yield new Rule(
            'OA-0036',
            'A03',
            S::High,
            'Laravel support window',
            'The installed major may lack security updates.',
            'Check the Laravel release policy and plan upgrades.',
            function () {
                $end = config('owaspadvisor.support_until.'.(int) app()->version());

                return $end ? now()->toDateString() <= $end : null;
            },
            'composer.lock',
            'releases'
        );
        yield new Rule(
            'OA-0081',
            'A08',
            S::High,
            'Composer plugin policy',
            'Unrestricted plugins can execute code during builds.',
            'Allow only reviewed Composer plugins.',
            function () use ($read) {
                $plugins = $read('composer.json')['config']['allow-plugins'] ?? false;

                return $plugins !== true && (! is_array($plugins) || ! ($plugins['*'] ?? false));
            },
            'composer.json'
        );
        yield new Rule(
            'OA-0082',
            'A08',
            S::Low,
            'Local commit signing preference',
            'Commits may lack an author signature.',
            'Review commit.gpgsign and verify upstream branch requirements.',
            function () {
                if (! file_exists(base_path('.git'))) {
                    return null;
                }
                $p = new Process(['git', 'config', '--bool', '--get', 'commit.gpgsign'], base_path());
                $p->run();
                if (! $p->isSuccessful()) {
                    return null;
                }

                return trim($p->getOutput()) === 'true' ? true : Finding::review('Signing preference is off.');
            },
            null,
            'deployment',
            'check_git_signing'
        );
        yield new Rule(
            'OA-0083',
            'A08',
            S::Low,
            'Build workflow evidence',
            'Unreviewed builds may bypass release checks.',
            'Review required checks, dependency verification and deployment approval.',
            fn () => is_dir(base_path('.github/workflows')) || is_file(base_path('.gitlab-ci.yml')) ? new Finding(Status::Unknown, 'Workflow found. Review enforcement on the server.') : Finding::review('No GitHub or GitLab workflow found. Verify external CI.'),
            null,
            'deployment',
            'check_ci_integrity'
        );
    }
}
