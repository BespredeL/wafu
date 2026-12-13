<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Traits;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;

trait ModuleHelperTrait
{
    /**
     * Create a Decision with optional response from context.
     *
     * @param Context         $context
     * @param ActionInterface $action
     * @param string          $reason
     * @param array           $matchData
     *
     * @return Decision
     */
    protected function createDecision(
        Context         $context,
        ActionInterface $action,
        string          $reason,
        array           $matchData = []
    ): Decision
    {
        $resp = $context->getAttribute(ContextKeys::RESPONSE);

        if (is_array($resp) && isset($resp['status'])) {
            return Decision::blockWithResponse(
                $action,
                $reason,
                (int)$resp['status'],
                (array)($resp['headers'] ?? []),
                (string)($resp['body'] ?? $reason),
                ['match' => $matchData]
            );
        }

        return Decision::block($action, $reason);
    }

    /**
     * Validate and filter regex patterns.
     *
     * @param array $patterns
     *
     * @return array
     */
    protected function validatePatterns(array $patterns): array
    {
        $validated = [];
        foreach ($patterns as $pattern) {
            if (!is_string($pattern) || $pattern === '') {
                continue;
            }

            // Validate regex pattern
            if (@preg_match($pattern, '') === false) {
                continue;
            }

            $validated[] = $pattern;
        }

        return $validated;
    }

    /**
     * Flatten array recursively to string values (and optionally keys).
     *
     * @param array $data
     * @param bool  $includeKeys Whether to include non-numeric array keys
     *
     * @return array
     */
    protected function flatten(array $data, bool $includeKeys = true): array
    {
        $maxDepth = 32;
        $maxItems = 10000;
        $maxValueLength = 8192;

        $result = [];
        $stack = [];

        $processed = 0;
        $scheduled = 0;

        $batch = [];

        foreach ($data as $key => $value) {
            if (count($batch) >= $maxItems) {
                break;
            }

            $batch[] = [$value, $key, 1];
        }

        for ($i = count($batch) - 1; $i >= 0; $i--) {
            $stack[] = $batch[$i];
            $scheduled++;
        }

        while ($stack !== [] && $processed < $maxItems) {
            $item = array_pop($stack);

            if (!is_array($item) || count($item) !== 3) {
                continue;
            }

            [$value, $key, $depth] = $item;
            $processed++;

            if ($includeKeys && is_string($key) && $key !== '' && !is_numeric($key)) {
                $result[] = $this->limitFlattenValue($key, $maxValueLength);
            }

            if (is_array($value)) {
                if ($depth >= $maxDepth) {
                    continue;
                }

                $children = [];

                foreach ($value as $childKey => $childValue) {
                    if ($scheduled + count($children) >= $maxItems) {
                        break;
                    }

                    $children[] = [
                        $childValue,
                        $childKey,
                        $depth + 1,
                    ];
                }

                for ($i = count($children) - 1; $i >= 0; $i--) {
                    $stack[] = $children[$i];
                    $scheduled++;
                }

                continue;
            }

            if (is_scalar($value) || $value === null) {
                $result[] = $this->limitFlattenValue(
                    $value === null ? '' : (string)$value,
                    $maxValueLength
                );
            }
        }

        return $result;
    }

    /**
     * Limit the size of an individual inspected value.
     *
     * @param string $value     Value to limit.
     * @param int    $maxLength Maximum length of the value.
     *
     * @return string Value limited to maximum length.
     */

    private function limitFlattenValue(string $value, int $maxLength): string
    {
        if (strlen($value) <= $maxLength) {
            return $value;
        }

        return substr($value, 0, $maxLength);
    }

    /**
     * Collect target values from context based on target list.
     *
     * @param Context $context
     * @param array   $targets
     *
     * @return array
     */
    protected function collectTargets(Context $context, array $targets): array
    {
        if (in_array('all', $targets, true) || in_array('payload', $targets, true)) {
            return $context->getFlattenedPayload(true);
        }

        $values = [];
        $maxValueLength = 8192;

        foreach ($targets as $target) {
            switch ($target) {
                case 'query':
                    foreach ($this->flatten($context->getQuery(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'body':
                    foreach ($this->flatten($context->getBody(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'cookies':
                    foreach ($this->flatten($context->getCookies(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'headers':
                    foreach (array_values($context->getHeaders()) as $value) {
                        if (is_scalar($value) || $value === null) {
                            $values[] = $this->limitFlattenValue(
                                $value === null ? '' : (string)$value,
                                $maxValueLength
                            );
                        }
                    }
                    break;

                case 'uri':
                    $values[] = $this->limitFlattenValue($context->getUri(), $maxValueLength);
                    break;

                case 'method':
                    $values[] = $this->limitFlattenValue($context->getMethod(), $maxValueLength);
                    break;

                case 'ip':
                    $values[] = $this->limitFlattenValue($context->getIp(), $maxValueLength);
                    break;
            }
        }

        return $values;
    }

    /**
     * Truncate string to maximum length.
     *
     * @param string $s
     * @param int    $max
     *
     * @return string
     */
    protected function truncate(string $s, int $max): string
    {
        if (mb_strlen($s) <= $max) {
            return $s;
        }

        return mb_substr($s, 0, $max) . '...';
    }
}