<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use RuntimeException;

/**
 * Bounds for request inspection and PCRE execution.
 *
 * Values come from the local "inspection" config section.
 */
final class InspectionLimits
{
    /**
     * Default maximum bytes.
     *
     * @var int
     */
    public const DEFAULT_MAX_BYTES = 1048576;

    /**
     * Default maximum items.
     *
     * @var int
     */
    public const DEFAULT_MAX_ITEMS = 10000;

    /**
     * Default maximum depth.
     *
     * @var int
     */
    public const DEFAULT_MAX_DEPTH = 32;

    /**
     * Default maximum PCRE match.
     *
     * @var int
     */
    public const DEFAULT_PCRE_MATCH = 100000;

    /**
     * Default maximum PCRE depth.
     *
     * @var int
     */
    public const DEFAULT_PCRE_DEPTH = 1000;

    /**
     * Maximum bytes ceiling.
     *
     * @var int
     */
    private const MAX_BYTES_CEILING = 16777216;

    /**
     * Maximum items ceiling.
     *
     * @var int
     */
    private const MAX_ITEMS_CEILING = 100000;

    /**
     * Maximum depth ceiling.
     *
     * @var int
     */
    private const MAX_DEPTH_CEILING = 512;

    /**
     * Maximum PCRE match ceiling.
     *
     * @var int
     */
    private const PCRE_MATCH_CEILING = 10000000;

    /**
     * Maximum PCRE depth ceiling.
     *
     * @var int
     */
    private const PCRE_DEPTH_CEILING = 100000;

    /**
     * Limits installed while a module is being constructed.
     *
     * Pattern text is compiled once, so the PCRE verbs must be known then.
     * The value is cleared as soon as construction finishes.
     *
     * @var self|null
     */
    private static ?self $active = null;

    /**
     * Inspection limits constructor.
     *
     * @param int $maxBytes       Maximum bytes
     * @param int $maxItems       Maximum items
     * @param int $maxDepth       Maximum depth
     * @param int $pcreMatchLimit Maximum PCRE match
     * @param int $pcreDepthLimit Maximum PCRE depth
     */
    public function __construct(
        public readonly int $maxBytes,
        public readonly int $maxItems,
        public readonly int $maxDepth,
        public readonly int $pcreMatchLimit,
        public readonly int $pcreDepthLimit
    )
    {
    }

    /**
     * Get default inspection limits.
     *
     * @return self Default inspection limits
     */
    public static function defaults(): self
    {
        return new self(
            self::DEFAULT_MAX_BYTES,
            self::DEFAULT_MAX_ITEMS,
            self::DEFAULT_MAX_DEPTH,
            self::DEFAULT_PCRE_MATCH,
            self::DEFAULT_PCRE_DEPTH
        );
    }

    /**
     * Create inspection limits from array.
     *
     * @param array $config Inspection section. Missing keys keep the defaults.
     *
     * @return self Inspection limits
     */
    public static function fromArray(array $config): self
    {
        return new self(
            self::intOption($config, 'max_bytes', self::DEFAULT_MAX_BYTES, 1, self::MAX_BYTES_CEILING),
            self::intOption($config, 'max_items', self::DEFAULT_MAX_ITEMS, 1, self::MAX_ITEMS_CEILING),
            self::intOption($config, 'max_depth', self::DEFAULT_MAX_DEPTH, 1, self::MAX_DEPTH_CEILING),
            self::intOption($config, 'pcre_match_limit', self::DEFAULT_PCRE_MATCH, 1, self::PCRE_MATCH_CEILING),
            self::intOption($config, 'pcre_depth_limit', self::DEFAULT_PCRE_DEPTH, 1, self::PCRE_DEPTH_CEILING)
        );
    }

    /**
     * Get inspection limits as array.
     *
     * @return array Inspection limits as array
     */
    public function toArray(): array
    {
        return [
            'max_bytes'        => $this->maxBytes,
            'max_items'        => $this->maxItems,
            'max_depth'        => $this->maxDepth,
            'pcre_match_limit' => $this->pcreMatchLimit,
            'pcre_depth_limit' => $this->pcreDepthLimit,
        ];
    }

    /**
     * Use inspection limits.
     *
     * @param InspectionLimits|null $limits Inspection limits
     *
     * @return void Use inspection limits
     */
    public static function use(?self $limits): void
    {
        self::$active = $limits;
    }

    /**
     * Get active inspection limits.
     *
     * @return self Active inspection limits
     */
    public static function active(): self
    {
        return self::$active ?? self::defaults();
    }

    /**
     * Get integer option.
     *
     * @param array  $config  Configuration
     * @param string $key     Configuration key
     * @param int    $default Default value
     * @param int    $min     Minimum value
     * @param int    $max     Maximum value
     *
     * @return int Integer option
     */
    private static function intOption(array $config, string $key, int $default, int $min, int $max): int
    {
        if (!array_key_exists($key, $config)) {
            return $default;
        }

        $value = $config[$key];
        if (!is_int($value)) {
            throw new RuntimeException("Config key \"inspection.{$key}\" must be an integer");
        }

        if ($value < $min || $value > $max) {
            throw new RuntimeException("Config key \"inspection.{$key}\" must be between {$min} and {$max}");
        }

        return $value;
    }
}
