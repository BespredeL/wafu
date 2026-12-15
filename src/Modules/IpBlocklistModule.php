<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\Net;
use Bespredel\Wafu\Traits\ModuleHelperTrait;

final class IpBlocklistModule implements ModuleInterface
{
    use ModuleHelperTrait;

    /**
     * Hash table for exact IP matches (O(1) lookup)
     *
     * @var array
     */
    private array $exactIps = [];

    /**
     * List of CIDR blocks (for range matching)
     *
     * @var array
     */
    private array $cidrBlocks = [];

    /**
     * Ip blocklist module constructor.
     *
     * @param array                $blocklist Blocklist (IP addresses and CIDR blocks)
     * @param ActionInterface|null $onMatch   On match action (allow, block, challenge)
     * @param string               $reason    Reason (IP blocked)
     */
    public function __construct(
        array                    $blocklist = [],
        private ?ActionInterface $onMatch = null,
        private string           $reason = 'IP blocked'
    )
    {
        $this->optimizeBlocklist($blocklist);
    }

    /**
     * Optimize blocklist by separating exact IPs and CIDR blocks.
     *
     * @param array $blocklist Blocklist (IP addresses and CIDR blocks)
     *
     * @return void Optimize blocklist
     */
    private function optimizeBlocklist(array $blocklist): void
    {
        foreach ($blocklist as $rule) {
            if (!is_string($rule) || $rule === '') {
                continue;
            }

            if (str_contains($rule, '/')) {
                // CIDR block
                $this->cidrBlocks[] = $rule;
            } else {
                // Exact IP address - use hash table for O(1) lookup
                $this->exactIps[$rule] = true;
            }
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
        if ($this->onMatch === null) {
            return null;
        }

        $ip = $context->getIp();
        if ($ip === '' || $ip === '0.0.0.0') {
            return null;
        }

        // Fast O(1) lookup for exact IP matches
        if (isset($this->exactIps[$ip])) {
            $matchData = [
                'module' => self::class,
                'ip'     => $ip,
                'rule'   => 'exact_ip',
            ];
            $context->setAttribute(ContextKeys::MATCH, $matchData);

            return $this->createDecision($context, $this->onMatch, $this->reason, $matchData);
        }

        // Check CIDR blocks only if no exact match found
        if ($this->cidrBlocks !== []) {
            foreach ($this->cidrBlocks as $cidr) {
                if (Net::ipInCidr($ip, $cidr)) {
                    $matchData = [
                        'module' => self::class,
                        'ip'     => $ip,
                        'rule'   => $cidr,
                    ];
                    $context->setAttribute(ContextKeys::MATCH, $matchData);

                    return $this->createDecision($context, $this->onMatch, $this->reason, $matchData);
                }
            }
        }

        return null;
    }
}