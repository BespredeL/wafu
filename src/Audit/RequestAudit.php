<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Audit;

use Bespredel\Wafu\Contracts\AuditWriter;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Storage\FileStorage;
use Bespredel\Wafu\Support\RequestRedactor;
use ReflectionClass;
use RuntimeException;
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
     * @param string|null $path          Directory parent for the attacker marks. Also the file path of the default writer.
     * @param int         $maxValueBytes
     * @param int         $trackSeconds  How long to keep recording the client after a match.
     * @param AuditWriter $writer        Where each redacted record is stored.
     */
    public function __construct(
        private bool        $enabled = false,
        private ?string     $path = null,
        private int         $maxValueBytes = self::DEFAULT_MAX_VALUE_BYTES,
        private int         $trackSeconds = self::DEFAULT_TRACK_SECONDS,
        private AuditWriter $writer = new JsonFileAuditWriter()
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
        $file = is_string($path) && $path !== '' ? $path : null;
        $maxFileBytes = is_int($section['max_file_bytes'] ?? null) ? $section['max_file_bytes'] : self::DEFAULT_MAX_FILE_BYTES;

        return new self(
            (bool)($section['enabled'] ?? false),
            $file,
            is_int($section['max_value_bytes'] ?? null) ? $section['max_value_bytes'] : self::DEFAULT_MAX_VALUE_BYTES,
            is_int($section['track_seconds'] ?? null) ? $section['track_seconds'] : self::DEFAULT_TRACK_SECONDS,
            self::writer($section, $file, $maxFileBytes)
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

            if ($triggered) {
                $this->watch($ip);
            }

            $this->writer->write($this->recordOf($context, $decision, $phase, $triggered ? 'trigger' : 'follow'));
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
     * @return array<string, mixed>
     */
    private function recordOf(Context $context, Decision $decision, string $phase, string $watch): array
    {
        $max = $this->maxValueBytes;

        return [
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

        $base = $this->path !== null
            ? dirname($this->path)
            : FileStorage::privateTempDir('wafu-audit');
        $directory = $base . DIRECTORY_SEPARATOR . 'wafu-audit-ips';

        return $this->attackers = new FileStorage($directory, 0);
    }

    /**
     * @param array       $section
     * @param string|null $path
     * @param int         $maxFileBytes
     *
     * @return AuditWriter
     */
    private static function writer(array $section, ?string $path, int $maxFileBytes): AuditWriter
    {
        $class = $section['writer'] ?? null;
        if (!is_string($class) || $class === '' || $class === JsonFileAuditWriter::class) {
            return new JsonFileAuditWriter($path, $maxFileBytes);
        }

        if (!class_exists($class) || !is_subclass_of($class, AuditWriter::class)) {
            throw new RuntimeException('Config key "access_log.writer" must be a class that implements AuditWriter');
        }

        $reflection = new ReflectionClass($class);
        $constructor = $reflection->getConstructor();
        if ($constructor !== null && $constructor->getNumberOfRequiredParameters() > 0) {
            throw new RuntimeException('Config key "access_log.writer" must be constructable without arguments');
        }

        $writer = $reflection->newInstance();
        if (!$writer instanceof AuditWriter) {
            throw new RuntimeException('Config key "access_log.writer" must be a class that implements AuditWriter');
        }

        return $writer;
    }
}
