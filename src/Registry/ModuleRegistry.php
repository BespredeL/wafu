<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Registry;

use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\InspectionLimits;
use ReflectionClass;
use RuntimeException;

/**
 * Module registry.
 * Extends AbstractRegistry to follow DRY principle.
 */
final class ModuleRegistry extends AbstractRegistry
{
    /**
     * Modules config.
     *
     * @var array
     */
    private array $modulesConfig;

    /**
     * Action registry.
     *
     * @var ActionRegistry
     */
    private ActionRegistry $actionRegistry;

    /**
     * Pattern registry.
     *
     * @var PatternRegistry
     */
    private PatternRegistry $patternRegistry;

    /**
     * Limits applied while pattern modules compile their expressions.
     *
     * @var InspectionLimits
     */
    private InspectionLimits $limits;

    /**
     * Cached module instances.
     *
     * @var array
     */
    private array $instances = [];

    /**
     * Module registry constructor.
     *
     * @param array                 $modulesConfig   Modules config
     * @param ActionRegistry        $actionRegistry  Action registry
     * @param PatternRegistry|null  $patternRegistry Pattern registry
     * @param InspectionLimits|null $limits          Limits
     */
    public function __construct(
        array             $modulesConfig,
        ActionRegistry    $actionRegistry,
        ?PatternRegistry  $patternRegistry = null,
        ?InspectionLimits $limits = null
    )
    {
        $this->modulesConfig = $modulesConfig;
        $this->actionRegistry = $actionRegistry;
        $this->patternRegistry = $patternRegistry ?? new PatternRegistry([]);
        $this->limits = $limits ?? InspectionLimits::defaults();
    }

    /**
     * Get the module by name from the config.
     *
     * @param string $name Name of the module
     *
     * @return ModuleInterface Module instance
     *
     * @throws \ReflectionException If the module class does not exist
     * @throws \RuntimeException If the module is not defined in config
     */
    public function get(string $name): ModuleInterface
    {
        if (isset($this->instances[$name])) {
            return $this->instances[$name];
        }

        if (!array_key_exists($name, $this->modulesConfig)) {
            throw new RuntimeException("Module '{$name}' is not defined in config");
        }

        $config = $this->modulesConfig[$name];

        if (!is_array($config)) {
            throw new RuntimeException("Module '{$name}' configuration must be an array");
        }

        $class = $config['class'] ?? null;

        if (!is_string($class) || trim($class) === '') {
            throw new RuntimeException("Module '{$name}' must define a valid 'class'");
        }

        if (!class_exists($class)) {
            throw new RuntimeException("Module class '{$class}' for '{$name}' does not exist");
        }

        if (!is_subclass_of($class, ModuleInterface::class)) {
            throw new RuntimeException("Module '{$name}' class '{$class}' must implement ModuleInterface");
        }

        $reflection = new ReflectionClass($class);
        if (!$reflection->isInstantiable()) {
            throw new RuntimeException(
                "Module '{$name}' class '{$class}' is not instantiable"
            );
        }

        InspectionLimits::use($this->limits);
        try {
            $instance = $this->instantiate($class, $config);
        }
        finally {
            InspectionLimits::use(null);
        }

        return $this->instances[$name] = $instance;
    }

    /**
     * Create a module from the config.
     *
     * Supported Features:
     *  - constructor injection by parameter names
     *  - snake_case keys (on_match) => camelCase (onMatch)
     *  - auto-resolve action aliases into real ones ActionInterface:
     *      on_match, on_exceed, on_deny, action, actions
     *  - resolve pattern sets:
     *      patterns: ['sql_keywords', 'xss_basic'] => will be expanded into real regex
     *      patterns: ['/regex/i', ...]             => remains as is
     *
     * @param class-string $class  Class name
     * @param array        $config Configuration
     *
     * @return object Instantiated object
     *
     * @throws \ReflectionException If the class does not exist
     * @throws \RuntimeException If the configuration is not an array
     */
    protected function instantiate(string $class, array $config): object
    {
        unset($config['class']);

        $config = $this->hydrateActions($config);
        $config = $this->hydratePatterns($config);

        return parent::instantiate($class, $config);
    }

    /**
     * Convert action aliases from the config to real ActionInterface.
     *
     * Keys we support:
     *  - on_match: "block"
     *  - on_exceed: "block"
     *  - on_deny: "block"
     *  - action: "log"
     *  - actions: ["log", "block"]
     *
     * @param array $config Configuration
     *
     * @return array Hydrated configuration
     *
     * @throws \ReflectionException If the action class does not exist
     * @throws \RuntimeException If the action is not defined in config
     */
    private function hydrateActions(array $config): array
    {
        $singleKeys = ['on_match', 'on_exceed', 'on_deny', 'action'];
        foreach ($singleKeys as $key) {
            if (isset($config[$key]) && is_string($config[$key])) {
                $config[$key] = $this->actionRegistry->get($config[$key]);
            }
        }

        if (isset($config['actions']) && is_array($config['actions'])) {
            $resolved = [];
            foreach ($config['actions'] as $alias) {
                if (!is_string($alias)) {
                    throw new RuntimeException("Action aliases in '{$key}' configuration must be strings");
                }

                $resolved[] = $this->actionRegistry->get($alias);
            }

            $config['actions'] = $resolved;
        }

        return $config;
    }

    /**
     * Expands patterns if pattern set names are specified.
     *
     * Supports:
     *  - patterns: ['sql_keywords', 'xss_basic'] -> will be expanded into a list of regex
     *  - patterns: ['/foo/i', '/bar/i'] -> remains as is
     *
     * Rule of determination:
     *  - if the element does NOT match the regex (does not start with '/' or '#'),
     *    We assume that this is the name of a set in PatternRegistry.
     *
     * @param array $config Configuration with patterns
     *
     * @return array Hydrated configuration
     *
     * @throws \RuntimeException If the pattern references are not non-empty strings
     */
    private function hydratePatterns(array $config): array
    {
        if (!isset($config['patterns']) || !is_array($config['patterns'])) {
            return $config;
        }

        $expanded = [];

        foreach ($config['patterns'] as $item) {
            if (!is_string($item) || $item === '') {
                throw new RuntimeException('Pattern references must be non-empty strings');
            }

            $first = $item[0];
            if ($first === '/' || $first === '#') {
                $expanded[] = $item;
                continue;
            }

            foreach ($this->patternRegistry->get($item) as $pattern) {
                $expanded[] = $pattern;
            }
        }

        $config['patterns'] = $expanded;

        return $config;
    }
}