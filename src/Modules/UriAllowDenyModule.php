<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Traits\ModuleHelperTrait;

final class UriAllowDenyModule implements ModuleInterface
{
    use ModuleHelperTrait;

    /**
     * Compiled regex patterns.
     *
     * @var array
     */
    private array $validatedAllowRegex = [];

    /**
     * Compiled regex patterns.
     *
     * @var array
     */
    private array $validatedDenyRegex = [];

    /**
     * Logic:
     * - if allow is set, and the uri does not match any allow => deny
     * - if deny is set, and the uri matches any deny => deny
     *
     * @param array                $allowRegex  Regex allowlist
     * @param array                $denyRegex   Regex denylist
     * @param array                $allowPrefix Allow prefixes (faster regex)
     * @param array                $denyPrefix  Deny prefixes
     * @param ActionInterface|null $onDeny      On deny action (allow, block, challenge)
     * @param string               $reason      Reason (URI is not allowed)
     */
    public function __construct(
        array                    $allowRegex = [],
        array                    $denyRegex = [],
        private array            $allowPrefix = [],
        private array            $denyPrefix = [],
        private ?ActionInterface $onDeny = null,
        private string           $reason = 'URI is not allowed'
    )
    {
        $this->validatedAllowRegex = $this->limitPatterns($this->validatePatterns($allowRegex));
        $this->validatedDenyRegex = $this->limitPatterns($this->validatePatterns($denyRegex));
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
        if ($this->onDeny === null) {
            return null;
        }

        $uri = $context->getUri() ?: '/';

        // Size is checked before allow-prefix, decoding, and regex.
        // A huge URI must not skip the check via allow_prefix "/" or reach PCRE.
        $context->inspectString($uri);
        if ($context->getInspectionIncompleteReason() !== null) {
            return $this->deny($context, '[oversized uri]', 'inspection', 'incomplete');
        }

        $decodedUri = rawurldecode($uri);
        $normalizedUri = preg_replace('#/{2,}#', '/', $decodedUri);
        if (!is_string($normalizedUri)) {
            return $this->deny($context, $uri, 'inspection', 'normalize-failed');
        }
        $variants = array_unique([$uri, $decodedUri, $normalizedUri]);

        // deny prefix
        foreach ($this->denyPrefix as $p) {
            if (!is_string($p) || $p === '') {
                continue;
            }
            foreach ($variants as $v) {
                if (str_starts_with($v, $p)) {
                    return $this->deny($context, $uri, 'denyPrefix', $p);
                }
            }
        }

        // deny regex
        foreach ($this->validatedDenyRegex as $rx) {
            foreach ($variants as $v) {
                $result = @preg_match($rx, $v);
                if ($result === false || $result === 1) {
                    return $this->deny($context, $uri, 'denyRegex', $rx);
                }
            }
        }

        // allow prefix/regex logic
        if ($this->allowPrefix !== [] || $this->validatedAllowRegex !== []) {
            foreach ($this->allowPrefix as $p) {
                if (is_string($p) && $p !== '' && str_starts_with($uri, $p)) {
                    return null;
                }
            }

            foreach ($this->validatedAllowRegex as $rx) {
                $result = @preg_match($rx, $uri);
                if ($result === false) {
                    return $this->deny($context, $uri, 'allowRegex', $rx);
                }
                if ($result === 1) {
                    return null;
                }
            }

            // didn't get anywhere from allow => deny
            return $this->deny($context, $uri, 'allow', 'no-match');
        }

        return null;
    }

    /**
     * Deny request.
     *
     * @param Context $context WAFU context
     * @param string  $uri     URI
     * @param string  $type    Type (denyPrefix, denyRegex, allow, no-match)
     * @param string  $rule    Rule (denyPrefix, denyRegex, allow, no-match)
     *
     * @return Decision Deny decision
     */
    private function deny(Context $context, string $uri, string $type, string $rule): Decision
    {
        $context->setAttribute(ContextKeys::MATCH, [
            'module' => self::class,
            'uri'    => $uri,
            'type'   => $type,
            'rule'   => $rule,
        ]);

        return Decision::block($this->onDeny, $this->reason);
    }

    /**
     * Apply PCRE execution limits to validated patterns.
     *
     * @param string[] $patterns Patterns
     *
     * @return string[] Limited patterns
     */
    private function limitPatterns(array $patterns): array
    {
        $limited = [];
        foreach ($patterns as $pattern) {
            $limited[] = $this->applyPcreLimits($pattern);
        }

        return $limited;
    }
}