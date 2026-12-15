<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use RuntimeException;

final class ConfigLoader
{
    /**
     * Load WAFU configuration.
     *
     * Supports:
     *  - path to PHP file
     *  - array
     *
     * @param array|string $config WAFU config
     *
     * @return array WAFU config
     *
     * @throws RuntimeException If the config is invalid
     */
    public static function load(array|string $config): array
    {
        if (is_string($config)) {
            $realPath = realpath($config);
            if ($realPath === false || !is_file($realPath)) {
                throw new RuntimeException("WAFU config file not found: {$config}");
            }

            if (!is_file($realPath)) {
                throw new RuntimeException("WAFU config path is not a file: {$config}");
            }

            $basename = basename($realPath);
            if (!str_ends_with(strtolower($basename), '.php')) {
                throw new RuntimeException('WAFU config file must have a .php extension');
            }

            $loaded = require $realPath;

            if (!is_array($loaded)) {
                throw new RuntimeException('WAFU config file must return an array');
            }

            return self::normalize($loaded);
        }

        if (is_array($config)) {
            return self::normalize($config);
        }

        throw new RuntimeException('Invalid WAFU config source');
    }

    /**
     * Normalization and basic validation of the config.
     *
     * @param array $config WAFU config
     *
     * @return array Normalized WAFU config
     *
     * @throws \ReflectionException If the config is invalid
     */
    private static function normalize(array $config): array
    {
        $defaults = [
            'enabled'    => true,
            'pipeline'   => [],
            'modules'    => [],
            'patterns'   => [],
            'actions'    => [],
            'inspection' => InspectionLimits::defaults()->toArray(),
            'access_log' => [
                'enabled'         => false,
                'writer'          => null,
                'path'            => null,
                'track_seconds'   => 3600,
                'max_file_bytes'  => 10485760,
                'max_value_bytes' => 2048,
            ],
        ];

        $config = array_replace_recursive($defaults, $config);

        ConfigSchemaValidator::validate($config);

        return $config;
    }
}