<?php

namespace Dgtlss\OWASPAdvisor;

use Dgtlss\OWASPAdvisor\Commands\OWASPInfoCommand;
use Dgtlss\OWASPAdvisor\Commands\SecurityAuditCommand;
use Illuminate\Support\ServiceProvider;

final class OWASPAdvisorServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $repository = $this->app['config'];
        $settings = $repository->get('owaspadvisor', []);
        if (! $this->app->configurationIsCached() || ($settings['schema'] ?? null) !== 2) {
            // v1 published dormant switches as true. Do not activate network I/O on upgrade.
            if ($settings && ! isset($settings['schema'])) {
                $settings['reporting']['notify_on_high_risk'] = false;
                $settings['checks']['supply_chain']['check_composer_audit'] = false;
            }
            $defaults = require __DIR__.'/../config/owaspadvisor.php';
            $repository->set('owaspadvisor', $this->withDefaults($defaults, $settings));
        }
        $this->app->singleton(OWASPAdvisor::class);
        $this->app->alias(OWASPAdvisor::class, 'owaspadvisor');
    }

    private function withDefaults(array $defaults, array $settings): array
    {
        foreach ($settings as $key => $value) {
            // A user-supplied list replaces the entire default list.
            if (is_array($value) && isset($defaults[$key]) && is_array($defaults[$key]) && ! array_is_list($defaults[$key]) && $key !== 'recommended') {
                $value = $this->withDefaults($defaults[$key], $value);
            }
            $defaults[$key] = $value;
        }

        return $defaults;
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'owaspadvisor');
        if (! $this->app->runningInConsole()) {
            return;
        }
        $this->publishes([__DIR__.'/../config/owaspadvisor.php' => config_path('owaspadvisor.php')], ['config', 'owaspadvisor-config']);
        $this->publishes([__DIR__.'/../resources/views' => resource_path('views/vendor/owaspadvisor')], ['views', 'owaspadvisor-views']);
        $this->commands([
            Commands\ReviewCommand::class,
            Commands\AsvsCommand::class,
            Commands\CoverageCommand::class,
            Commands\AdvisoriesCommand::class,
            Commands\MaturityCommand::class,
            Commands\UpdateCommand::class,

            SecurityAuditCommand::class,
            OWASPInfoCommand::class,
            Commands\InstallCommand::class,
            Commands\DoctorCommand::class,
            Commands\ExplainCommand::class,
            Commands\BaselineCommand::class,
            Commands\HistoryCommand::class,
            Commands\CompareCommand::class,
            Commands\ReportCommand::class,
            Commands\FixCommand::class,
        ]);
    }
}
