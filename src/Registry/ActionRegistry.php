<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Registry;

use Bespredel\Wafu\Contracts\ActionInterface;
use ReflectionClass;
use RuntimeException;

/**
 * Action registry.
 * Extends AbstractRegistry to follow DRY principle.
 */
final class ActionRegistry extends AbstractRegistry
{
    /**
     * Actions config.
     *
     * @var array
     */
    private array $actionsConfig;

    /**
     * Cached Action instances.
     *
     * @var array
     */
    private array $instances = [];

    /**
     * Action registry constructor.
     *
     * @param array $actionsConfig Actions config
     */
    public function __construct(array $actionsConfig)
    {
        $this->actionsConfig = $actionsConfig;
    }

    /**
     * Get an action by name.
     *
     * @param string $name Name of the action
     *
     * @return ActionInterface Action instance
     *
     * @throws \ReflectionException If the action class does not exist
     * @throws \RuntimeException If the action is not defined in config
     * @throws \RuntimeException If the action configuration is not an array
     * @throws \RuntimeException If the action class does not implement ActionInterface
     */
    public function get(string $name): ActionInterface
    {
        if (isset($this->instances[$name])) {
            return $this->instances[$name];
        }

        if (!array_key_exists($name, $this->actionsConfig)) {
            throw new RuntimeException("Action '{$name}' is not defined in config");
        }

        $config = $this->actionsConfig[$name];

        if (!is_array($config)) {
            throw new RuntimeException("Action '{$name}' configuration must be an array");
        }

        $class = $config['class'] ?? null;

        if (!is_string($class) || trim($class) === '') {
            throw new RuntimeException("Action '{$name}' must define a valid 'class'");
        }

        if (!class_exists($class)) {
            throw new RuntimeException("Action class '{$class}' for '{$name}' does not exist");
        }

        if (!is_subclass_of($class, ActionInterface::class)) {
            throw new RuntimeException("Action '{$name}' class '{$class}' must implement ActionInterface");
        }

        $reflection = new ReflectionClass($class);
        if (!$reflection->isInstantiable()) {
            throw new RuntimeException("Action '{$name}' class '{$class}' is not instantiable");
        }

        $instance = $this->instantiate($class, $config);

        return $this->instances[$name] = $instance;
    }
}