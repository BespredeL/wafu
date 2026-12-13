<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Storage;

use RuntimeException;
use Throwable;

/**
 * File-based storage for rate limiting and tracking.
 * Follows SRP by separating storage concerns from business logic.
 */
final class FileStorage
{
    /**
     * Last cleanup at timestamp.
     *
     * @var int
     */
    private int $lastCleanupAt = 0;

    /**
     *
     * @param string $storageDir
     * @param int    $gcProbability    1/N requests triggers GC (e.g. 100 => 1%)
     * @param int    $ttlMultiplier    ttl = interval * ttlMultiplier
     * @param int    $cleanupCooldown  Cleanup cooldown in seconds
     * @param int    $cleanupBatchSize Cleanup batch size
     */
    public function __construct(
        private string $storageDir,
        private int    $gcProbability = 100,
        private int    $ttlMultiplier = 5,
        private int    $cleanupCooldown = 15,
        private int    $cleanupBatchSize = 50
    )
    {
        if ($this->ttlMultiplier < 1 || $this->cleanupCooldown < 0 || $this->cleanupBatchSize < 1) {
            throw new RuntimeException('Invalid storage cleanup configuration');
        }

        $this->ensureDirectoryExists();
    }

    /**
     * Read data from storage file.
     *
     * @param string $key The key to read
     *
     * @return array|null
     */
    public function read(string $key): ?array
    {
        return $this->withStorageLock(LOCK_SH, function () use ($key): ?array {
            $fp = @fopen($this->getFilePath($key), 'c+b');

            if ($fp === false) {
                return null;
            }

            try {
                if (!flock($fp, LOCK_SH | LOCK_NB)) {
                    return null;
                }

                rewind($fp);
                $raw = stream_get_contents($fp);

                if ($raw === false || $raw === '') {
                    return null;
                }

                $data = json_decode($raw, true);

                if (json_last_error() !== JSON_ERROR_NONE || !is_array($data)) {
                    return null;
                }

                return $data;
            }
            finally {
                @flock($fp, LOCK_UN);
                fclose($fp);
            }
        });
    }

    /**
     * Write data to storage file with locking.
     *
     * @param string $key  The key to write
     * @param array  $data The data to write
     *
     * @return bool True if the data was written successfully, false otherwise
     */
    public function write(string $key, array $data): bool
    {
        return $this->withStorageLock(LOCK_SH, function () use ($key, $data): bool {
            $fp = @fopen($this->getFilePath($key), 'c+b');

            if ($fp === false) {
                return false;
            }

            try {
                if (!flock($fp, LOCK_EX | LOCK_NB)) {
                    return false;
                }

                return $this->rewrite($fp, $data);
            }
            finally {
                @flock($fp, LOCK_UN);
                fclose($fp);
            }
        });
    }

    /**
     * Atomically update a storage record.
     *
     * The callback receives the current record or null when it does not exist.
     * It must return the complete new record.
     *
     * @param string                  $key The key to update
     * @param callable(?array): array $callback
     *
     * @return array Updated record
     *
     * @throws RuntimeException
     */
    public function update(string $key, callable $callback): array
    {
        return $this->withStorageLock(LOCK_SH, function () use ($key, $callback): array {
            $fp = @fopen($this->getFilePath($key), 'c+b');

            if ($fp === false) {
                throw new RuntimeException('Unable to open storage file');
            }

            try {
                if (!flock($fp, LOCK_EX)) {
                    throw new RuntimeException('Unable to acquire storage lock');
                }

                rewind($fp);
                $raw = stream_get_contents($fp);

                if ($raw === false) {
                    throw new RuntimeException('Unable to read storage file');
                }

                $current = null;
                if ($raw !== '') {
                    $current = json_decode($raw, true);

                    if (json_last_error() !== JSON_ERROR_NONE || !is_array($current)) {
                        throw new RuntimeException('Storage file contains invalid JSON');
                    }
                }

                $updated = $callback($current);

                if (!is_array($updated)) {
                    throw new RuntimeException('Storage update callback must return an array');
                }

                if (!$this->rewrite($fp, $updated)) {
                    throw new RuntimeException('Unable to write storage file');
                }

                return $updated;
            }
            catch (Throwable $e) {
                if ($e instanceof RuntimeException) {
                    throw $e;
                }

                throw new RuntimeException('Storage update failed', 0, $e);
            }
            finally {
                @flock($fp, LOCK_UN);
                fclose($fp);
            }
        });
    }

    /**
     * Cleanup expired entries.
     *
     * @param int $interval The interval to cleanup
     *
     * @return void
     */
    public function cleanup(int $interval): void
    {
        if ($interval <= 0 || !$this->shouldRunCleanup()) {
            return;
        }

        $this->withStorageLock(LOCK_EX, function () use ($interval): void {
            $cutoff = time() - ($interval * $this->ttlMultiplier);
            $processed = 0;

            $handle = @opendir($this->storageDir);

            if ($handle === false) {
                return;
            }

            try {
                while (($entry = readdir($handle)) !== false) {
                    if ($processed >= $this->cleanupBatchSize) {
                        break;
                    }

                    if (!preg_match('/\A[a-f0-9]{64}\.json\z/', $entry)) {
                        continue;
                    }

                    $file = $this->storageDir . DIRECTORY_SEPARATOR . $entry;
                    if (is_link($file) || !is_file($file)) {
                        continue;
                    }

                    $raw = @file_get_contents($file);

                    // Never delete files that cannot be read or parsed.
                    if ($raw === false || $raw === '') {
                        continue;
                    }

                    $data = json_decode($raw, true);

                    if (json_last_error() !== JSON_ERROR_NONE || !is_array($data)) {
                        continue;
                    }

                    if (!isset($data['ls']) || !is_numeric($data['ls'])) {
                        continue;
                    }

                    if ((int)$data['ls'] < $cutoff) {
                        if (@unlink($file)) {
                            $processed++;
                        }
                    }
                }
            }
            finally {
                closedir($handle);
            }
        });
    }

    /**
     * Execute a callback within a storage lock.
     *
     * @param int      $mode     The lock mode (LOCK_SH or LOCK_EX)
     * @param callable $callback The callback to execute
     *
     * @return mixed The result of the callback
     *
     * @throws RuntimeException
     */
    private function withStorageLock(int $mode, callable $callback): mixed
    {
        $lockPath = $this->storageDir . DIRECTORY_SEPARATOR . '.storage.lock';
        $fp = @fopen($lockPath, 'c+b');

        if ($fp === false) {
            throw new RuntimeException('Unable to open storage coordination lock');
        }

        try {
            if (!flock($fp, $mode)) {
                throw new RuntimeException('Unable to acquire storage coordination lock');
            }

            return $callback();
        }
        finally {
            @flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    /**
     * Get file path for key.
     *
     * @param string $key The key to get the file path for
     *
     * @return string
     */
    private function getFilePath(string $key): string
    {
        return $this->storageDir
            . DIRECTORY_SEPARATOR
            . hash('sha256', $key)
            . '.json';
    }

    /**
     * Ensure storage directory exists and is writable.
     *
     * @return void
     *
     * @throws RuntimeException
     */
    private function ensureDirectoryExists(): void
    {
        if (is_link($this->storageDir)) {
            throw new RuntimeException('Storage directory must not be a symbolic link');
        }

        $realPath = realpath($this->storageDir);

        if ($realPath === false) {
            if (!mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
                throw new RuntimeException('Storage directory cannot be created: ' . $this->storageDir);
            }

            $realPath = realpath($this->storageDir);
        }

        if ($realPath === false || !is_dir($realPath) || !is_writable($realPath)) {
            throw new RuntimeException('Storage directory is not writable: ' . $this->storageDir);
        }

        if (is_link($realPath)) {
            throw new RuntimeException('Storage directory must not be a symbolic link');
        }

        $this->storageDir = $realPath;
    }

    /**
     * Rewrite file content.
     *
     * @param resource $fp      The file pointer
     * @param array    $payload The data to write
     *
     * @return bool
     */
    private function rewrite($fp, array $payload): bool
    {
        try {
            $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        }
        catch (Throwable $e) {
            throw new RuntimeException('Unable to encode storage data', 0, $e);
        }

        if (!rewind($fp) || !ftruncate($fp, 0)) {
            return false;
        }

        $length = strlen($json);
        $written = 0;

        while ($written < $length) {
            $result = fwrite($fp, substr($json, $written));

            if ($result === false || $result === 0) {
                return false;
            }

            $written += $result;
        }

        return fflush($fp);
    }

    /**
     * Check if cleanup should run.
     *
     * @return bool True if cleanup should run, false otherwise
     */
    private function shouldRunCleanup(): bool
    {
        if ($this->gcProbability <= 0) {
            return false;
        }

        if (random_int(1, $this->gcProbability) !== 1) {
            return false;
        }

        $now = time();

        if ($this->lastCleanupAt > 0 && ($now - $this->lastCleanupAt) < $this->cleanupCooldown) {
            return false;
        }

        $this->lastCleanupAt = $now;

        return true;
    }
}