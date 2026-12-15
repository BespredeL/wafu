<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Storage;

use Random\RandomException;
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
     * File storage constructor.
     *
     * @param string $storageDir       Storage directory
     * @param int    $gcProbability    1/N requests triggers GC (e.g. 100 => 1%)
     * @param int    $ttlMultiplier    ttl = interval * ttlMultiplier
     * @param int    $cleanupCooldown  Cleanup cooldown in seconds
     * @param int    $cleanupBatchSize Cleanup batch size
     *
     * @throws \RuntimeException If the storage cleanup configuration is invalid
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
     * Direct child of the system temp directory, named per application.
     *
     * The directory is not nested under a shared predictable parent, so another
     * local user cannot plant that parent and inherit files created inside it.
     *
     * @param string $name Short storage name, for example "wafu-rl".
     *
     * @return string Private temporary directory
     *
     * @throws \RuntimeException If the storage directory name is invalid
     * @throws \RuntimeException If the application directory cannot be determined
     */
    public static function privateTempDir(string $name): string
    {
        if (preg_match('/\A[a-z0-9][a-z0-9-]{0,32}\z/', $name) !== 1) {
            throw new RuntimeException('Invalid storage directory name');
        }

        $documentRoot = $_SERVER['DOCUMENT_ROOT'] ?? getcwd();
        $appRoot = realpath($documentRoot ?: '') ?: getcwd();

        if (!is_string($appRoot) || $appRoot === '') {
            throw new RuntimeException('Unable to determine application directory');
        }

        return rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR)
            . DIRECTORY_SEPARATOR
            . $name
            . '-'
            . hash('sha256', $appRoot);
    }

    /**
     * Read data from storage file.
     *
     * @param string $key The key to read
     *
     * @return array|null Storage data
     *
     * @throws \RuntimeException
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
     * @param string                  $key      The key to update
     * @param callable(?array): array $callback Callback to update the storage record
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
     * @return void Cleanup expired entries
     *
     * @throws RandomException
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
     * @return string File path for key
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
     * @return void Ensure storage directory exists and is writable
     *
     * @throws RuntimeException
     */
    private function ensureDirectoryExists(): void
    {
        $this->assertNoSymlinkAncestors($this->storageDir);

        if (!is_dir($this->storageDir)) {
            $existing = $this->storageDir;
            while (!is_dir($existing) && $existing !== dirname($existing)) {
                $existing = dirname($existing);
            }

            if (!$this->isSafeParent($existing)) {
                throw new RuntimeException('Storage parent directory is not private: ' . $existing);
            }

            if (!@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
                throw new RuntimeException('Storage directory cannot be created: ' . $this->storageDir);
            }
        }

        $realPath = realpath($this->storageDir);

        if ($realPath === false || !is_dir($realPath) || is_link($realPath)) {
            throw new RuntimeException('Storage directory must not be a symbolic link');
        }

        if (!$this->isOwnedByCurrentUser($realPath)) {
            throw new RuntimeException('Storage directory is not owned by the current user');
        }

        @chmod($realPath, 0700);

        if (PHP_OS_FAMILY !== 'Windows') {
            clearstatcache(true, $realPath);
            $perms = fileperms($realPath);
            if ($perms === false || ($perms & 0077) !== 0) {
                throw new RuntimeException('Storage directory is group- or world-accessible');
            }
        }

        if (!is_writable($realPath)) {
            throw new RuntimeException('Storage directory is not writable: ' . $this->storageDir);
        }

        $this->storageDir = $realPath;
    }

    /**
     * A parent may be the system temp directory or a private directory we own.
     *
     * @param string $parent Parent directory
     *
     * @return bool Is safe parent
     */
    private function isSafeParent(string $parent): bool
    {
        if (is_link($parent) || !is_dir($parent)) {
            return false;
        }

        $realParent = realpath($parent);
        if ($realParent === false || is_link($realParent)) {
            return false;
        }

        $temp = realpath(sys_get_temp_dir());
        if ($temp !== false && $realParent === $temp) {
            return true;
        }

        if (!$this->isOwnedByCurrentUser($realParent)) {
            return false;
        }

        if (PHP_OS_FAMILY === 'Windows') {
            return true;
        }

        $perms = fileperms($realParent);

        return $perms !== false && ($perms & 0022) === 0;
    }

    /**
     * Check if path is owned by the current user.
     *
     * @param string $path Path to check
     *
     * @return bool Is owned by current user
     */
    private function isOwnedByCurrentUser(string $path): bool
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return true;
        }

        $owner = @fileowner($path);
        if ($owner === false) {
            return false;
        }

        $uid = function_exists('posix_geteuid') ? posix_geteuid() : getmyuid();

        return $owner === $uid;
    }

    /**
     * Assert that path does not contain a symbolic link.
     *
     * @param string $path Path to check
     *
     * @return void Assert that path does not contain a symbolic link
     *
     * @throws \RuntimeException If the path contains a symbolic link
     */
    private function assertNoSymlinkAncestors(string $path): void
    {
        $cursor = $path;
        while ($cursor !== dirname($cursor)) {
            if (is_link($cursor)) {
                throw new RuntimeException('Storage path must not contain a symbolic link');
            }

            $cursor = dirname($cursor);
        }
    }

    /**
     * Rewrite file content.
     *
     * @param resource $fp      The file pointer
     * @param array    $payload The data to write
     *
     * @return bool True if the file was rewritten successfully, false otherwise
     *
     * @throws \RuntimeException If the storage data cannot be encoded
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
     * @throws \Random\RandomException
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