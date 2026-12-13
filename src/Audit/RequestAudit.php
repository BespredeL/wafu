<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Audit;

use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Storage\FileStorage;
use Bespredel\Wafu\Support\RequestRedactor;
use Throwable;

/**
 * After a protection module matches, records that client and their later requests.
 *
 * Ordinary traffic is not written. A write failure never changes the decision.
 */
final class RequestAudit
{
    private const DEFAULT_MAX_FILE_BYTES = 10485760;

    private const DEFAULT_MAX_VALUE_BYTES = 2048;

    private const DEFAULT_TRACK_SECONDS = 3600;

    private RequestRedactor $redactor;

    private ?FileStorage $attackers = null;

    /**
     * @param bool        $enabled
     * @param string|null $path
     * @param int         $maxFileBytes
     * @param int         $maxValueBytes
     * @param int         $trackSeconds How long to keep recording the client after a match.
     */
    public function __construct(
        private bool    $enabled = false,
        private ?string $path = null,
        private int     $maxFileBytes = self::DEFAULT_MAX_FILE_BYTES,
        private int     $maxValueBytes = self::DEFAULT_MAX_VALUE_BYTES,
        private int     $trackSeconds = self::DEFAULT_TRACK_SECONDS
    )
    {
        $this->redactor = new RequestRedactor();
    }

    /**
     * @param array $config Full WAFU config.
     *
     * @return self
     */
    public static function fromConfig(array $config): self
    {
        $section = is_array($config['access_log'] ?? null) ? $config['access_log'] : [];
        $path = $section['path'] ?? null;

        return new self(
            (bool)($section['enabled'] ?? false),
            is_string($path) && $path !== '' ? $path : null,
            is_int($section['max_file_bytes'] ?? null) ? $section['max_file_bytes'] : self::DEFAULT_MAX_FILE_BYTES,
            is_int($section['max_value_bytes'] ?? null) ? $section['max_value_bytes'] : self::DEFAULT_MAX_VALUE_BYTES,
            is_int($section['track_seconds'] ?? null) ? $section['track_seconds'] : self::DEFAULT_TRACK_SECONDS
        );
    }

    /**
     * @param Context  $context
     * @param Decision $decision
     * @param string   $phase request|response
     *
     * @return void
     */
    public function record(Context $context, Decision $decision, string $phase = 'request'): void
    {
        if (!$this->enabled) {
            return;
        }

        try {
            $ip = $context->getIp();
            $triggered = $this->moduleTriggered($context, $decision);
            $watching = $triggered || $this->isWatched($ip);

            if (!$watching) {
                return;
            }

            $this->append($this->line($context, $decision, $phase, $triggered ? 'trigger' : 'follow'));

            if ($triggered) {
                $this->watch($ip);
            }
        }
        catch (Throwable) {
            // The audit trail must not block or pass a request by itself.
        }
    }

    /**
     * @param Context  $context
     * @param Decision $decision
     * @param string   $phase
     * @param string   $watch trigger|follow
     *
     * @return string
     */
    private function line(Context $context, Decision $decision, string $phase, string $watch): string
    {
        $max = $this->maxValueBytes;
        $record = [
            'ts'       => gmdate('c'),
            'phase'    => $phase,
            'watch'    => $watch,
            'decision' => $decision->isBlocked() ? 'block' : ($watch === 'trigger' ? 'match' : 'allow'),
            'reason'   => $decision->getReason(),
            'ip'       => $context->getIp(),
            'method'   => $context->getMethod(),
            'uri'      => $this->redactor->value($context->getUri(), $max),
            'status'   => $context->getAttribute(ContextKeys::HTTP_STATUS_CODE),
            'headers'  => $this->redactor->headers($context->getHeaders(), $max),
            'query'    => $this->redactor->value($context->getQuery(), $max),
            'body'     => $this->redactor->value($context->getBody(), $max),
            'cookies'  => $this->redactor->value($context->getCookies(), $max),
            'match'    => $this->redactor->value($context->getAttribute(ContextKeys::MATCH), $max),
        ];

        $json = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($json)) {
            $json = '{}';
        }

        return $json . "\n";
    }

    /**
     * A module matched on this pass, including report mode where the request is still allowed.
     *
     * @param Context  $context
     * @param Decision $decision
     *
     * @return bool
     */
    private function moduleTriggered(Context $context, Decision $decision): bool
    {
        if ($decision->isBlocked()) {
            return true;
        }

        return is_array($context->getAttribute(ContextKeys::REPORT_DECISION));
    }

    /**
     * @param string $ip
     *
     * @return bool
     */
    private function isWatched(string $ip): bool
    {
        if ($ip === '') {
            return false;
        }

        $data = $this->attackers()->read($ip);
        if (!is_array($data) || !isset($data['until']) || !is_numeric($data['until'])) {
            return false;
        }

        return (int)$data['until'] >= time();
    }

    /**
     * @param string $ip
     *
     * @return void
     */
    private function watch(string $ip): void
    {
        if ($ip === '') {
            return;
        }

        $now = time();
        $this->attackers()->write($ip, [
            'until' => $now + max(1, $this->trackSeconds),
            'ls'    => $now,
        ]);
    }

    /**
     * @return FileStorage
     */
    private function attackers(): FileStorage
    {
        if ($this->attackers instanceof FileStorage) {
            return $this->attackers;
        }

        $directory = dirname($this->resolvePath()) . DIRECTORY_SEPARATOR . 'wafu-audit-ips';

        return $this->attackers = new FileStorage($directory, 0);
    }

    /**
     * @param string $line
     *
     * @return void
     */
    private function append(string $line): void
    {
        $path = $this->resolvePath();
        $directory = dirname($path);

        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            return;
        }

        if (is_link($path)) {
            return;
        }

        if (is_file($path) && filesize($path) >= $this->maxFileBytes) {
            return;
        }

        $handle = @fopen($path, 'ab');
        if ($handle === false) {
            return;
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                return;
            }

            $stat = fstat($handle);
            if (is_array($stat) && ($stat['size'] ?? 0) >= $this->maxFileBytes) {
                return;
            }

            fwrite($handle, $line);
            fflush($handle);
        }
        finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }

        @chmod($path, 0600);
    }

    /**
     * @return string
     */
    private function resolvePath(): string
    {
        if ($this->path !== null) {
            return $this->path;
        }

        return FileStorage::privateTempDir('wafu-audit')
            . DIRECTORY_SEPARATOR
            . 'requests.jsonl';
    }
}
