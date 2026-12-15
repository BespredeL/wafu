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
    /**
     * Default maximum file size in bytes.
     */
    private const DEFAULT_MAX_FILE_BYTES = 10485760;

    /**
     * Default maximum value bytes.
     */
    private const DEFAULT_MAX_VALUE_BYTES = 2048;

    /**
     * Default track seconds.
     */
    private const DEFAULT_TRACK_SECONDS = 3600;

    /**
     * Request redactor instance.
     */
    private RequestRedactor $redactor;

    /**
     * Attackers file storage instance.
     */
    private ?FileStorage $attackers = null;

    /**
     * RequestAudit constructor.
     *
     * @param bool        $enabled       Enabled
     * @param string|null $path          Directory parent for the attacker marks. Also the file path of the default writer.
     * @param int         $maxValueBytes Maximum value bytes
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
     * Create a RequestAudit instance from the WAFU config.
     *
     * @param array $config Full WAFU config
     *
     * @return self RequestAudit instance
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
     * Record a request or response.
     *
     * @param Context  $context  Context instance
     * @param Decision $decision Decision instance
     * @param string   $phase    request|response
     *
     * @return void Record request or response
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
     * Get the record of a request or response.
     *
     * @param Context  $context  Context instance
     * @param Decision $decision Decision instance
     * @param string   $phase    Phase
     * @param string   $watch    Watch type
     *
     * @return array Record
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
     * @param Context  $context  Context instance
     * @param Decision $decision Decision instance
     *
     * @return bool Module triggered
     */
    private function moduleTriggered(Context $context, Decision $decision): bool
    {
        if ($decision->isBlocked()) {
            return true;
        }

        return is_array($context->getAttribute(ContextKeys::REPORT_DECISION));
    }

    /**
     * Check if an IP is being watched.
     *
     * @param string $ip IP address
     *
     * @return bool IP is being watched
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
     * Watch an IP.
     *
     * @param string $ip IP address
     *
     * @return void Watch IP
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
     * Get the attackers file storage instance.
     *
     * @return FileStorage Attackers file storage instance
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
     * Create an audit writer instance.
     *
     * @param array       $section      Access log section
     * @param string|null $path         Path to the audit file
     * @param int         $maxFileBytes Maximum file size in bytes
     *
     * @return AuditWriter Audit writer instance
     *
     * @throws \ReflectionException If the writer class is not valid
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
