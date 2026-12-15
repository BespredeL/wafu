<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Modules\Support\SlidingWindowCounter;
use Bespredel\Wafu\Storage\FileStorage;
use Bespredel\Wafu\Traits\ModuleHelperTrait;

/**
 * Rate limiting module.
 * Uses FileStorage to follow SRP - separates storage concerns from business logic.
 */
final class RateLimitModule implements ModuleInterface
{
    use ModuleHelperTrait;

    /**
     * File storage instance.
     *
     * @var FileStorage
     */
    private FileStorage $storage;

    /**
     * Sliding window counter instance.
     *
     * @var SlidingWindowCounter
     */
    private SlidingWindowCounter $counter;

    /**
     * Rate limit module constructor.
     *
     * @param int                  $limit         Max requests within interval
     * @param int                  $interval      Seconds window
     * @param ActionInterface|null $onExceed      On exceed action (allow, block, challenge)
     * @param string               $keyBy         Key by (ip|ip+uri)
     * @param string               $reason        Reason (rate limit exceeded)
     * @param string|null          $storageDir    Optional storage directory
     * @param int                  $gcProbability 1/N requests triggers GC (e.g. 100 => 1%)
     * @param int                  $ttlMultiplier TTL = interval * ttlMultiplier
     */
    public function __construct(
        private int              $limit = 100,
        private int              $interval = 60,
        private ?ActionInterface $onExceed = null,
        private string           $keyBy = 'ip', // ip|ip+uri
        private string           $reason = 'Rate limit exceeded',
        ?string                  $storageDir = null,
        private int              $gcProbability = 100,  // 1/N queries will launch GC (100 => 1%)
        private int              $ttlMultiplier = 5     // ttl = interval * ttlMultiplier
    )
    {
        $storageDir = $storageDir ?? FileStorage::privateTempDir('wafu-rl');

        $this->storage = new FileStorage($storageDir, $this->gcProbability, $this->ttlMultiplier);
        $this->counter = new SlidingWindowCounter($this->storage);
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
        if ($this->onExceed === null || $this->limit <= 0 || $this->interval <= 0) {
            return null;
        }

        $this->storage->cleanup($this->interval);

        $key = $this->buildKey($context);
        $result = $this->counter->hit($key, $this->limit, $this->interval);

        if ($result['exceeded']) {
            $matchData = [
                'module'   => self::class,
                'key'      => $this->keyBy,
                'limit'    => $this->limit,
                'interval' => $this->interval,
                'count'    => $result['count'],
            ];

            $context->setAttribute(ContextKeys::MATCH, $matchData);

            return $this->createDecision(
                $context,
                $this->onExceed,
                $this->reason,
                $matchData
            );
        }

        return null;
    }

    /**
     * Build key based on context.
     *
     * @param Context $context WAFU context
     *
     * @return string Key
     */
    private function buildKey(Context $context): string
    {
        if ($this->keyBy === 'ip+uri') {
            return $context->getIp() . '|' . $context->getUri();
        }

        return $context->getIp();
    }
}