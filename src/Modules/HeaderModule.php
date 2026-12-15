<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Traits\ModuleHelperTrait;

final class HeaderModule implements ModuleInterface
{
    use ModuleHelperTrait;

    /**
     * Compiled patterns.
     *
     * @var array
     */
    private array $compiledPatterns = [];


    /**
     * Header module constructor.
     *
     * @param array                $headers  HTTP headers
     * @param array                $patterns Patterns (regular expressions)
     * @param ActionInterface|null $onMatch  On match action (allow, block, challenge)
     * @param string               $reason   Reason (suspicious header detected)
     */
    public function __construct(
        private array            $headers = ['User-Agent'],
        array                    $patterns = [],
        private ?ActionInterface $onMatch = null,
        private string           $reason = 'Suspicious header detected'
    )
    {
        foreach ($this->validatePatterns($patterns) as $pattern) {
            $this->compiledPatterns[] = $this->applyPcreLimits($pattern);
        }
    }

    /**
     * Handle request.
     *
     * @param Context $context WAFU context
     *
     * @return Decision|null WAFU decision
     */
    public function handle(Context $context): ?Decision
    {
        if ($this->onMatch === null || $this->compiledPatterns === []) {
            return null;
        }

        foreach ($this->headers as $headerName) {
            $value = $context->getHeader($headerName);
            if ($value === null || $value === '') {
                continue;
            }

            // Enforce inspection limits before running regex patterns.
            $value = $context->inspectString($value);

            $inspectionError = $context->getInspectionIncompleteReason();
            if ($inspectionError !== null) {
                $matchData = [
                    'module'           => self::class,
                    'header'           => $headerName,
                    'inspection_error' => $inspectionError,
                ];

                $context->setAttribute(ContextKeys::MATCH, $matchData);

                return $this->createDecision($context, $this->onMatch, 'Request inspection incomplete', $matchData);
            }

            foreach ($this->compiledPatterns as $pattern) {
                $result = @preg_match($pattern, $value);

                // A PCRE execution error must not be treated as no match.
                if ($result === false) {
                    $matchData = [
                        'module'        => self::class,
                        'header'        => $headerName,
                        'pattern'       => $pattern,
                        'pcre_error'    => preg_last_error(),
                        'error_message' => preg_last_error_msg(),
                    ];

                    $context->setAttribute(ContextKeys::MATCH, $matchData);

                    return $this->createDecision($context, $this->onMatch, 'Regular expression inspection failed', $matchData);
                }

                if ($result === 1) {
                    $matchData = [
                        'module'  => self::class,
                        'header'  => $headerName,
                        'pattern' => $pattern,
                        'value'   => $this->truncate($value, 512),
                    ];

                    $context->setAttribute(ContextKeys::MATCH, $matchData);

                    return $this->createDecision($context, $this->onMatch, $this->reason, $matchData);
                }
            }
        }

        return null;
    }
}