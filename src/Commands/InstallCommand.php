<?php

namespace Dgtlss\OWASPAdvisor\Commands;

use Dgtlss\OWASPAdvisor\Reporting\History;
use Illuminate\Console\Command;

use function Laravel\Prompts\select;

final class InstallCommand extends Command
{
    protected $signature = 'owasp:install {--profile=}';

    protected $description = 'Publish configuration and choose an assessment profile';

    public function handle(History $history): int
    {
        $path = config_path('owaspadvisor.php');
        if (file_exists($path)) {
            $this->warn('Configuration already exists. No changes.');

            return 1;
        }
        $profiles = array_keys(config('owaspadvisor.profiles'));
        $profile = $this->option('profile') ?? ($this->input->isInteractive() ? select('Choose an assessment profile', $profiles) : 'web');
        if (! in_array($profile, $profiles, true)) {
            return 2;
        }
        $source = file_get_contents(__DIR__.'/../../config/owaspadvisor.php');
        $history->write($path, preg_replace("/'profile'\\s*=>\\s*'web'/", "'profile' => ".var_export($profile, true), $source, 1));
        $this->info("Installed $profile configuration.");

        return 0;
    }
}
