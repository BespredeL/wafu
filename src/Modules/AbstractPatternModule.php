<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Traits\ModuleHelperTrait;

abstract class AbstractPatternModule implements ModuleInterface
{
    use ModuleHelperTrait;

    /**
     * Maximum PCRE match operations.
     */
    private const PCRE_LIMIT_MATCH = 100000;

    /**
     * Maximum PCRE recursion depth.
     */
    private const PCRE_LIMIT_DEPTH = 1000;

    /**
     * Compiled patterns.
     *
     * @var array
     */
    protected array $compiledPatterns = [];

    /**
     *
     * @param array                $targets
     * @param array                $patterns
     * @param ActionInterface|null $onMatch
     * @param string               $reason
     */
    public function __construct(
        protected array            $targets = ['query', 'body'],
        array                      $patterns = [],
        protected ?ActionInterface $onMatch = null,
        protected string           $reason = 'Attack pattern matched'
    )
    {
        $patterns = $patterns !== [] ? $patterns : $this->getDefaultPatterns();

        foreach ($this->validatePatterns($patterns) as $pattern) {
            $this->compiledPatterns[] = $this->applyPcreLimits($pattern);
        }
    }

    /**
     * Handle request.
     *
     * @param Context $context
     *
     * @return Decision|null
     */
    public function handle(Context $context): ?Decision
    {
        if ($this->onMatch === null || $this->compiledPatterns === []) {
            return null;
        }

        $values = $this->collectTargets($context, $this->targets);

        $inspectionError = $context->getInspectionIncompleteReason();
        if ($inspectionError !== null) {
            $matchData = [
                'module'           => static::class,
                'inspection_error' => $inspectionError,
                'targets'          => $this->targets,
            ];

            $context->setAttribute(ContextKeys::MATCH, $matchData);

            return $this->createDecision($context, $this->onMatch, 'Request inspection incomplete', $matchData);
        }

        if ($values === []) {
            return null;
        }

        foreach ($this->compiledPatterns as $pattern) {
            foreach ($values as $value) {
                $value = (string)$value;
                if ($value === '') {
                    continue;
                }

                $result = @preg_match($pattern, $value);

                // A PCRE execution error must not be treated as no match.
                if ($result === false) {
                    $matchData = [
                        'module'        => static::class,
                        'pattern'       => $pattern,
                        'pcre_error'    => preg_last_error(),
                        'error_message' => preg_last_error_msg(),
                        'targets'       => $this->targets,
                    ];

                    $context->setAttribute(ContextKeys::MATCH, $matchData);

                    return $this->createDecision($context, $this->onMatch, 'Regular expression inspection failed', $matchData);
                }

                if ($result === 1) {
                    $matchData = [
                        'module'  => static::class,
                        'pattern' => $pattern,
                        'value'   => $this->truncate($value, 512),
                        'targets' => $this->targets,
                    ];

                    $context->setAttribute(ContextKeys::MATCH, $matchData);

                    return $this->createDecision($context, $this->onMatch, $this->reason, $matchData);
                }
            }
        }

        return null;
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

    private function applyPcreLimits(string $pattern): string
    {
        $delimiter = $pattern[0];

        return $delimiter
            . '(*LIMIT_MATCH=' . self::PCRE_LIMIT_MATCH . ')'
            . '(*LIMIT_DEPTH=' . self::PCRE_LIMIT_DEPTH . ')'
            . substr($pattern, 1);
    }

    /**
     * Get default patterns for the module.
     * Override in child classes to provide module-specific patterns.
     *
     * @return array
     */
    protected function getDefaultPatterns(): array
    {
        return [];
    }
}