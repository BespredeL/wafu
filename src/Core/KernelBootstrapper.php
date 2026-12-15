<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use Bespredel\Wafu\Registry\ActionRegistry;
use Bespredel\Wafu\Registry\ModuleRegistry;
use Bespredel\Wafu\Registry\PatternRegistry;

final class KernelBootstrapper
{
    /**
     * Sections that may be updated by a signed remote ruleset.
     *
     * @var string[]
     */
    private const REMOTE_ALLOWED_SECTIONS = [
        'pipeline',
        'actions',
        'patterns',
        'modules',
    ];

    /**
     * Configuration keys that must always remain local.
     *
     * @var string[]
     */
    private const LOCAL_ONLY_KEYS = [
        'enabled',
        'mode',
        'trusted_proxies',
        'trust_forwarded_headers',
        'remote_rules',
        'inspection',
        'access_log',
    ];

    /**
     * Bootstrap the kernel.
     *
     * @param array      $localConfig  Local configuration
     * @param array|null $remoteConfig Remote configuration
     *
     * @return array Bootstrapper result
     */
    public function bootstrap(array $localConfig, ?array $remoteConfig): array
    {
        $config = $this->mergeConfigs($localConfig, $remoteConfig);
        $limits = InspectionLimits::fromArray(
            is_array($config['inspection'] ?? null) ? $config['inspection'] : []
        );
        $config['inspection'] = $limits->toArray();

        $actionRegistry = new ActionRegistry($config['actions'] ?? []);
        $patternRegistry = new PatternRegistry($config['patterns'] ?? []);
        $moduleRegistry = new ModuleRegistry(
            $config['modules'] ?? [],
            $actionRegistry,
            $patternRegistry,
            $limits
        );

        $engine = new Engine(
            $moduleRegistry,
            $config['pipeline'] ?? [],
            $this->resolveMode($config)
        );

        return [
            'config'          => $config,
            'actionRegistry'  => $actionRegistry,
            'patternRegistry' => $patternRegistry,
            'moduleRegistry'  => $moduleRegistry,
            'engine'          => $engine,
        ];
    }

    /**
     * Resolve the mode of operation.
     *
     * @param array $config Configuration array
     *
     * @return string Mode of operation
     */
    private function resolveMode(array $config): string
    {
        $mode = (string)($config['mode'] ?? Engine::MODE_ENFORCE);

        if (!in_array($mode, [Engine::MODE_ENFORCE, Engine::MODE_REPORT], true)) {
            return Engine::MODE_ENFORCE;
        }

        return $mode;
    }

    /**
     * Merge local and remote configurations.
     *
     * Remote configuration is restricted to explicitly allowed sections.
     * Critical application settings always remain local.
     *
     * @param array      $local  Local configuration
     * @param array|null $remote Remote configuration
     *
     * @return array Merged configuration
     */
    private function mergeConfigs(array $local, ?array $remote): array
    {
        if ($remote === null) {
            return $local;
        }

        $remoteRules = (array)($local['remote_rules'] ?? []);
        $strategy = ($remoteRules['merge_strategy'] ?? 'remote_wins') === 'local_wins'
            ? 'local_wins'
            : 'remote_wins';

        foreach (self::REMOTE_ALLOWED_SECTIONS as $section) {
            if (!array_key_exists($section, $remote)) {
                continue;
            }

            if (!is_array($remote[$section])) {
                continue;
            }

            $localSection = $local[$section] ?? [];

            if (!is_array($localSection)) {
                continue;
            }

            $remoteSection = $remote[$section];

            // An empty remote section must not switch the WAF off.
            if ($remoteSection === [] && $localSection !== []) {
                continue;
            }

            // Do not allow remote rules to introduce arbitrary modules/actions.
            if (in_array($section, ['actions', 'modules'], true)) {
                $remoteSection = array_intersect_key($remoteSection, $localSection);
            }

            $mergedSection = $this->mergeValues($localSection, $remoteSection, $strategy);

            // Class names are always defined by the local application.
            if (in_array($section, ['actions', 'modules'], true)) {
                foreach ($localSection as $name => $definition) {
                    if (
                        !is_array($definition)
                        || !array_key_exists('class', $definition)
                        || !isset($mergedSection[$name])
                        || !is_array($mergedSection[$name])
                    ) {
                        continue;
                    }

                    $mergedSection[$name]['class'] = $definition['class'];
                }
            }

            $local[$section] = $mergedSection;
        }

        // Explicitly preserve all local-only settings.
        foreach (self::LOCAL_ONLY_KEYS as $key) {
            if (array_key_exists($key, $local)) {
                continue;
            }

            unset($local[$key]);
        }

        return $local;
    }

    /**
     * Recursively merge configuration values.
     *
     * Numeric lists are replaced as a whole instead of merged by index.
     *
     * @param array  $local    Local values
     * @param array  $remote   Remote values
     * @param string $strategy Merge strategy
     *
     * @return array Merged values
     */
    private function mergeValues(array $local, array $remote, string $strategy): array
    {
        if (array_is_list($local) || array_is_list($remote)) {
            if ($strategy !== 'remote_wins' || $remote === []) {
                return $local;
            }

            return $remote;
        }

        $result = $local;

        foreach ($remote as $key => $remoteValue) {
            if (!array_key_exists($key, $local)) {
                if ($strategy === 'remote_wins') {
                    $result[$key] = $remoteValue;
                }

                continue;
            }

            $localValue = $local[$key];
            if (is_array($localValue) && is_array($remoteValue)) {
                $result[$key] = $this->mergeValues($localValue, $remoteValue, $strategy);

                continue;
            }

            if ($strategy === 'remote_wins') {
                $result[$key] = $remoteValue;
            }
        }

        return $result;
    }
}