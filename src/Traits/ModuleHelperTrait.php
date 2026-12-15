<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Traits;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\InspectionLimits;

trait ModuleHelperTrait
{
    /**
     * Create a Decision with optional response from context.
     *
     * @param Context         $context   Context to create decision for
     * @param ActionInterface $action    Action to take
     * @param string          $reason    Reason for the decision
     * @param array           $matchData Match data to include in the decision
     *
     * @return Decision Decision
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
     * @param array $patterns Patterns to validate
     *
     * @return array Validated patterns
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
     * Collect target values from context based on target list.
     *
     * @param Context $context Context to collect targets from
     * @param array   $targets Targets to collect
     *
     * @return array Collected targets
     */
    protected function collectTargets(Context $context, array $targets): array
    {
        if (in_array('all', $targets, true) || in_array('payload', $targets, true)) {
            return $context->getFlattenedPayload(true);
        }

        $values = [];
        foreach ($targets as $target) {
            switch ($target) {
                case 'query':
                    foreach ($context->flattenInput('query', $context->getQuery(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'body':
                    foreach ($context->flattenInput('body', $context->getBody(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'cookies':
                    foreach ($context->flattenInput('cookies', $context->getCookies(), true) as $value) {
                        $values[] = $value;
                    }
                    break;

                case 'headers':
                    foreach (array_values($context->getHeaders()) as $value) {
                        if (is_scalar($value) || $value === null) {
                            $values[] = $context->inspectString($value === null ? '' : (string)$value);
                        }
                    }
                    break;

                case 'uri':
                    $values[] = $context->inspectString($context->getUri());
                    break;

                case 'method':
                    $values[] = $context->inspectString($context->getMethod());
                    break;

                case 'ip':
                    $values[] = $context->inspectString($context->getIp());
                    break;
            }
        }

        return $values;
    }

    /**
     * Truncate string to maximum length.
     *
     * @param string $s   String to truncate
     * @param int    $max Maximum length
     *
     * @return string Truncated string
     */
    protected function truncate(string $s, int $max): string
    {
        if (mb_strlen($s) <= $max) {
            return $s;
        }

        return mb_substr($s, 0, $max) . '...';
    }

    /**
     * Add execution limits to a PCRE pattern.
     *
     * PCRE limit verbs are placed immediately after the opening delimiter.
     * They cannot increase limits configured by the PHP runtime.
     *
     * @param string $pattern Pattern to apply limits to.
     *
     * @return string Pattern with limits applied.
     */
    protected function applyPcreLimits(string $pattern): string
    {
        if ($pattern === '') {
            return $pattern;
        }

        $delimiter = $pattern[0];
        $limits = InspectionLimits::active();

        return $delimiter
            . '(*LIMIT_MATCH=' . $limits->pcreMatchLimit . ')'
            . '(*LIMIT_DEPTH=' . $limits->pcreDepthLimit . ')'
            . substr($pattern, 1);
    }
}