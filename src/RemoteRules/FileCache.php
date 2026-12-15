<?php

declare(strict_types=1);

namespace Bespredel\Wafu\RemoteRules;

use JsonException;
use RuntimeException;

final class FileCache
{
    /**
     * Default maximum size of the cache in bytes.
     *
     * @var int
     */
    private const DEFAULT_MAX_BYTES = 10485760; // 10 MB

    /**
     * File cache constructor.
     *
     * @param string $dir      Directory
     * @param string $fileName File name
     * @param int    $maxBytes Maximum size of the cache in bytes
     *
     * @throws \RuntimeException If the cache maximum size is not positive or invalid filename
     */
    public function __construct(
        private string $dir,
        private string $fileName = 'ruleset.json',
        private int    $maxBytes = self::DEFAULT_MAX_BYTES
    )
    {
        if ($this->maxBytes < 1) {
            throw new RuntimeException('Cache maximum size must be positive');
        }

        if (
            $this->fileName === ''
            || $this->fileName === '.'
            || $this->fileName === '..'
            || basename($this->fileName) !== $this->fileName
            || str_contains($this->fileName, "\0")
        ) {
            throw new RuntimeException('Invalid cache filename');
        }
    }

    /**
     * Get cache file path.
     *
     * @return string Cache file path
     */
    public function path(): string
    {
        $realDir = $this->resolveDirectory();

        return $realDir . DIRECTORY_SEPARATOR . $this->fileName;
    }

    /**
     * Check if cache file exists.
     *
     * @return bool Cache file exists
     */
    public function exists(): bool
    {
        if (!is_dir($this->dir)) {
            return false;
        }

        try {
            return $this->withLock(LOCK_SH, function (): bool {
                $path = $this->path();
                return !is_link($path) && is_file($path);
            });
        }
        catch (RuntimeException) {
            return false;
        }
    }

    /**
     * Read cache file.
     *
     * @return array|null Cache file content
     */
    public function read(): ?array
    {
        if (!is_dir($this->dir)) {
            return null;
        }

        try {
            return $this->withLock(LOCK_SH, function (): ?array {
                $path = $this->path();
                if (is_link($path) || !is_file($path)) {
                    return null;
                }

                $handle = @fopen($path, 'rb');
                if ($handle === false) {
                    return null;
                }

                try {
                    $stat = fstat($handle);

                    if (!is_array($stat) || !isset($stat['size']) || $stat['size'] < 1 || $stat['size'] > $this->maxBytes) {
                        return null;
                    }

                    // Read at most maxBytes + 1 to detect growth.
                    $raw = stream_get_contents($handle, $this->maxBytes + 1);

                    if ($raw === false || $raw === '' || strlen($raw) > $this->maxBytes) {
                        return null;
                    }

                    $data = json_decode($raw, true);

                    return is_array($data) ? $data : null;
                }
                finally {
                    fclose($handle);
                }
            });
        }
        catch (RuntimeException) {
            return null;
        }
    }

    /**
     * Write cache file.
     *
     * @param array $payload Cache payload
     *
     * @return void Write cache file
     *
     * @throws \RuntimeException
     */
    public function write(array $payload): void
    {
        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (strlen($json) > $this->maxBytes) {
            throw new RuntimeException('Cache payload exceeds maximum size');
        }

        try {
            $this->withLock(LOCK_EX, function () use ($json): void {
                $path = $this->path();
                if (is_link($path)) {
                    throw new RuntimeException('Cache file must not be a symbolic link');
                }

                $tmp = $path . '.' . bin2hex(random_bytes(16)) . '.tmp';
                $handle = @fopen($tmp, 'x+b');
                if ($handle === false) {
                    throw new RuntimeException('Failed to create temporary cache file');
                }

                try {
                    @chmod($tmp, 0600);

                    $length = strlen($json);
                    $offset = 0;
                    while ($offset < $length) {
                        $written = fwrite($handle, substr($json, $offset));
                        if ($written === false || $written === 0) {
                            throw new RuntimeException('Failed to write cache file');
                        }

                        $offset += $written;
                    }

                    if (!fflush($handle)) {
                        throw new RuntimeException('Failed to flush cache file');
                    }
                }
                catch (\Throwable $exception) {
                    fclose($handle);
                    @unlink($tmp);
                    throw $exception;
                }

                fclose($handle);

                if (!@rename($tmp, $path)) {
                    @unlink($tmp);
                    throw new RuntimeException('Failed to replace cache file');
                }

                @chmod($path, 0600);
            });
        }
        catch (JsonException $exception) {
            throw new RuntimeException('Failed to encode cache payload', 0, $exception);
        }
    }

    /**
     * Execute an operation under a cache lock.
     *
     * @param int      $operation Lock operation (LOCK_SH or LOCK_EX).
     * @param callable $callback  Callback to execute under lock.
     *
     * @return mixed Result of the callback
     *
     * @throws RuntimeException
     */
    private function withLock(int $operation, callable $callback): mixed
    {
        $realDir = $this->resolveDirectory();
        $lockPath = $realDir . DIRECTORY_SEPARATOR . '.wafu-cache.lock';
        if (is_link($lockPath)) {
            throw new RuntimeException('Cache lock must not be a symbolic link');
        }

        $lock = @fopen($lockPath, 'c+b');
        if ($lock === false) {
            throw new RuntimeException('Unable to open cache lock');
        }

        try {
            if (!flock($lock, $operation)) {
                throw new RuntimeException('Unable to acquire cache lock');
            }

            // Revalidate after acquiring the lock.
            if (is_link($lockPath) || realpath($this->dir) !== $realDir) {
                throw new RuntimeException('Cache directory changed during operation');
            }

            return $callback();
        }
        finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * Resolve and validate the cache directory.
     *
     * @return string Resolved and validated cache directory path.
     *
     * @throws RuntimeException
     */
    private function resolveDirectory(): string
    {
        if (!is_dir($this->dir) || is_link($this->dir)) {
            throw new RuntimeException('Invalid cache directory');
        }

        $realDir = realpath($this->dir);

        if ($realDir === false || !is_dir($realDir)) {
            throw new RuntimeException('Unable to resolve cache directory');
        }

        return $realDir;
    }

    /**
     * Check if cache is fresh.
     *
     * @param int $now       Current timestamp
     * @param int $fetchedAt Fetched at timestamp
     * @param int $ttl       Time to live
     *
     * @return bool Cache is fresh
     */
    public function isFresh(int $now, int $fetchedAt, int $ttl): bool
    {
        return $ttl > 0 && ($now - $fetchedAt) < $ttl;
    }
}