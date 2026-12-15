<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules\Support;

use Bespredel\Wafu\Storage\FileStorage;

final class SlidingWindowCounter
{
    /**
     * Sliding window counter constructor.
     *
     * @param FileStorage $storage File storage
     */
    public function __construct(private FileStorage $storage)
    {
    }

    /**
     * Hit the counter.
     *
     * @param string $key      The key to hit
     * @param int    $limit    The limit to hit
     * @param int    $interval The interval to hit
     *
     * @return array Array containing the count and whether the limit was exceeded
     */
    public function hit(string $key, int $limit, int $interval): array
    {
        if ($limit <= 0 || $interval <= 0) {
            throw new \InvalidArgumentException('Limit and interval must be greater than zero');
        }

        $now = time();
        $windowStart = $now - $interval;

        $updated = $this->storage->update(
            $key,
            function (?array $data) use ($now, $windowStart): array {
                $buckets = $this->normalizeBuckets($data['b'] ?? []);

                // Backward compatibility with the previous timestamp format.
                if ($buckets === [] && isset($data['t']) && is_array($data['t'])) {
                    foreach ($data['t'] as $timestamp) {
                        if (!is_numeric($timestamp)) {
                            continue;
                        }

                        $second = (int)$timestamp;

                        if ($second > 0) {
                            $buckets[$second] = ($buckets[$second] ?? 0) + 1;
                        }
                    }
                }

                foreach ($buckets as $timestamp => $count) {
                    if ($timestamp < $windowStart) {
                        unset($buckets[$timestamp]);
                    }
                }

                $buckets[$now] = ($buckets[$now] ?? 0) + 1;

                return [
                    'b'  => $buckets,
                    'ls' => $now,
                ];
            }
        );

        $total = array_sum($updated['b']);

        return [
            'count'    => $total,
            'exceeded' => $total > $limit,
        ];
    }

    /**
     * Normalize the buckets.
     *
     * @param mixed $rawBuckets The raw buckets
     *
     * @return array Normalized buckets
     */
    private function normalizeBuckets(mixed $rawBuckets): array
    {
        if (!is_array($rawBuckets)) {
            return [];
        }

        $normalized = [];

        foreach ($rawBuckets as $timestamp => $count) {
            if (!is_numeric($timestamp) || !is_numeric($count)) {
                continue;
            }

            $second = (int)$timestamp;
            $hits = max(0, (int)$count);

            if ($second <= 0 || $hits <= 0) {
                continue;
            }

            $normalized[$second] = $hits;
        }

        ksort($normalized);

        return $normalized;
    }
}