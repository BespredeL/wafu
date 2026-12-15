<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use Bespredel\Wafu\Contracts\AuditWriter;
use ReflectionClass;
use RuntimeException;

final class ConfigSchemaValidator
{
    /**
     * Validate the configuration schema.
     *
     * @param array $config WAFU config
     *
     * @return void Validate the configuration schema
     *
     * @throws RuntimeException If the config is invalid
     */
    public static function validate(array $config): void
    {
        if (!is_bool($config['enabled'])) {
            throw new RuntimeException('Config key "enabled" must be boolean');
        }

        if (!is_array($config['pipeline'])) {
            throw new RuntimeException('Config key "pipeline" must be an array');
        }

        if (!is_array($config['modules'])) {
            throw new RuntimeException('Config key "modules" must be an array');
        }

        if (!is_array($config['patterns'])) {
            throw new RuntimeException('Config key "patterns" must be an array');
        }

        if (!is_array($config['actions'])) {
            throw new RuntimeException('Config key "actions" must be an array');
        }

        $mode = (string)($config['mode'] ?? Engine::MODE_ENFORCE);
        if (!in_array($mode, [Engine::MODE_ENFORCE, Engine::MODE_REPORT], true)) {
            throw new RuntimeException('Config key "mode" must be "enforce" or "report"');
        }

        $remoteRules = $config['remote_rules'] ?? [];
        if (!is_array($remoteRules)) {
            throw new RuntimeException('Config key "remote_rules" must be an array');
        }

        $inspection = $config['inspection'] ?? [];
        if (!is_array($inspection)) {
            throw new RuntimeException('Config key "inspection" must be an array');
        }

        InspectionLimits::fromArray($inspection);
        self::validateAccessLog($config['access_log'] ?? []);

        foreach ($config['pipeline'] as $moduleName) {
            if (!isset($config['modules'][$moduleName])) {
                throw new RuntimeException("Module '{$moduleName}' declared in pipeline but not defined in modules");
            }
        }

        foreach ($config['modules'] as $name => $module) {
            if (!isset($module['class'])) {
                throw new RuntimeException("Module '{$name}' must define 'class'");
            }
            if (!class_exists($module['class'])) {
                throw new RuntimeException("Module class '{$module['class']}' for '{$name}' does not exist");
            }
        }

        foreach ($config['actions'] as $name => $action) {
            if (!isset($action['class'])) {
                throw new RuntimeException("Action '{$name}' must define 'class'");
            }
            if (!class_exists($action['class'])) {
                throw new RuntimeException("Action class '{$action['class']}' for '{$name}' does not exist");
            }
        }
    }

    /**
     * Validate the access log configuration.
     *
     * @param mixed $accessLog Access log configuration
     *
     * @return void Validate the access log configuration
     *
     * @throws RuntimeException If the access log configuration is invalid
     */
    private static function validateAccessLog(mixed $accessLog): void
    {
        if (!is_array($accessLog)) {
            throw new RuntimeException('Config key "access_log" must be an array');
        }

        if (array_key_exists('enabled', $accessLog) && !is_bool($accessLog['enabled'])) {
            throw new RuntimeException('Config key "access_log.enabled" must be boolean');
        }

        self::validateAccessLogInt($accessLog, 'track_seconds', 1, 604800);
        self::validateAccessLogInt($accessLog, 'max_file_bytes', 1024, 104857600);
        self::validateAccessLogInt($accessLog, 'max_value_bytes', 32, 65536);
        self::validateAuditWriter($accessLog['writer'] ?? null);

        if (!array_key_exists('path', $accessLog) || $accessLog['path'] === null) {
            return;
        }

        $path = $accessLog['path'];
        if (!is_string($path) || $path === '' || str_contains($path, "\0")) {
            throw new RuntimeException('Config key "access_log.path" must be a file path or null');
        }

        $name = basename($path);
        if ($name === '' || $name === '.' || $name === '..') {
            throw new RuntimeException('Config key "access_log.path" must name a file');
        }
    }

    /**
     * Validate the audit writer configuration.
     *
     * @param mixed $writer Audit writer configuration
     *
     * @return void Validate the audit writer configuration
     *
     * @throws RuntimeException If the audit writer configuration is invalid
     */
    private static function validateAuditWriter(mixed $writer): void
    {
        if ($writer === null) {
            return;
        }

        if (!is_string($writer) || !class_exists($writer) || !is_subclass_of($writer, AuditWriter::class)) {
            throw new RuntimeException('Config key "access_log.writer" must be a class that implements AuditWriter');
        }

        $constructor = (new ReflectionClass($writer))->getConstructor();
        if ($constructor !== null && $constructor->getNumberOfRequiredParameters() > 0) {
            throw new RuntimeException('Config key "access_log.writer" must be constructable without arguments');
        }
    }

    /**
     * Validate the access log integer configuration.
     *
     * @param array  $accessLog Access log configuration
     * @param string $key       Key
     * @param int    $min       Minimum value
     * @param int    $max       Maximum value
     *
     * @return void Validate the access log integer configuration
     *
     * @throws RuntimeException If the access log integer configuration is invalid
     */
    private static function validateAccessLogInt(array $accessLog, string $key, int $min, int $max): void
    {
        if (!array_key_exists($key, $accessLog)) {
            return;
        }

        $value = $accessLog[$key];
        if (!is_int($value) || $value < $min || $value > $max) {
            throw new RuntimeException("Config key \"access_log.{$key}\" must be between {$min} and {$max}");
        }
    }
}
