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
 * 404 abuse detection module.
 * Uses FileStorage to follow SRP - separates storage concerns from business logic.
 */
final class NotFoundAbuseModule implements ModuleInterface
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
     * Not found abuse module constructor.
     *
     * @param int                  $threshold     Max allowed 404 within interval
     * @param int                  $interval      Seconds window
     * @param ActionInterface|null $onExceed      On exceed action (allow, block, challenge)
     * @param string               $keyBy         Key by (ip|ip+uri)
     * @param string               $reason        Reason (excessive 404 detected)
     * @param string|null          $storageDir    Optional storage directory
     * @param int                  $gcProbability 1/N requests triggers GC (e.g. 100 => 1%)
     * @param int                  $ttlMultiplier TTL = interval * ttlMultiplier
     *
     * @throws \RuntimeException If the storage directory is not writable
     */
    public function __construct(
        private int              $threshold = 10,
        private int              $interval = 60,
        private ?ActionInterface $onExceed = null,
        private string           $keyBy = 'ip',
        private string           $reason = 'Excessive 404 detected',
        ?string                  $storageDir = null,
        private int              $gcProbability = 100,
        private int              $ttlMultiplier = 5
    )
    {
        $storageDir = $storageDir ?? FileStorage::privateTempDir('wafu-404');

        $this->storage = new FileStorage($storageDir, $this->gcProbability, $this->ttlMultiplier);
        $this->counter = new SlidingWindowCounter($this->storage);
    }

    /**
     * Handle the request.
     *
     * @param Context $context WAFU context
     *
     * @return Decision|null WAFU decision
     */
    public function handle(Context $context): ?Decision
    {
        if ($this->onExceed === null || $this->threshold <= 0 || $this->interval <= 0) {
            return null;
        }

        // Respond ONLY to 404
        $statusCode = $context->getAttribute(ContextKeys::HTTP_STATUS_CODE, 200);
        if ($statusCode !== 404) {
            return null;
        }

        $this->storage->cleanup($this->interval);

        $key = $this->buildKey($context);
        $result = $this->counter->hit($key, $this->threshold, $this->interval);
        $count = $result['count'];

        if ($result['exceeded']) {
            $matchData = [
                'module'    => self::class,
                'key'       => $this->keyBy,
                'threshold' => $this->threshold,
                'interval'  => $this->interval,
                'count'     => $count,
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
     * Build the key based on the configuration.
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
