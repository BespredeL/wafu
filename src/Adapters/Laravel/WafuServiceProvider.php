<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Adapters\Laravel;

use Bespredel\Wafu\Core\Kernel;
use Illuminate\Support\ServiceProvider;

final class WafuServiceProvider extends ServiceProvider
{
    /**
     * Register the service provider.
     *
     * @return void Service provider registration
     *
     * @throws \ReflectionException
     */
    public function register(): void
    {
        // Merging the default package config with the application config
        $this->mergeConfigFrom(__DIR__ . '/../../config/wafu.php', 'wafu');

        // Kernel as singleton to reuse registries/pipeline
        $this->app->singleton(Kernel::class, function ($app) {
            /** @var array $config */
            $config = $app['config']->get('wafu', []);
            return new Kernel($config);
        });
    }

    /**
     * Bootstrap the application events.
     *
     * @return void Service provider boot
     */
    public function boot(): void
    {
        // Publishing the config to config/wafu.php
        $this->publishes([
            __DIR__ . '/../../config/wafu.php' => config_path('wafu.php'),
        ], 'wafu-config');

        // Register the 'wafu' middleware alias if router is bound
        if ($this->app->bound('router')) {
            $this->app['router']->aliasMiddleware('wafu', WafuMiddleware::class);
        }
    }
}