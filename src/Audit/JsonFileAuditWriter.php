<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Audit;

use Bespredel\Wafu\Contracts\AuditWriter;
use Bespredel\Wafu\Storage\FileStorage;

/**
 * Appends one JSON line per record.
 */
final class JsonFileAuditWriter implements AuditWriter
{
    /**
     * @param string|null $path         Null uses a private temp file.
     * @param int         $maxFileBytes Stop appending once the file reaches this size.
     */
    public function __construct(
        private ?string $path = null,
        private int     $maxFileBytes = 10485760
    )
    {
    }

    /**
     * @param array<string, mixed> $record
     *
     * @return void
     */
    public function write(array $record): void
    {
        $json = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($json)) {
            return;
        }

        $this->append($json . "\n");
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
