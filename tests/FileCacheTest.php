<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\RemoteRules\FileCache;
use PHPUnit\Framework\TestCase;

final class FileCacheTest extends TestCase
{
    public function testNonExistentDirectoryDoesNotThrowException(): void
    {
        $nonExistentDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-non-existent-' . uniqid('', true);

        $cache = new FileCache($nonExistentDir, 'ruleset.json');

        self::assertFalse($cache->exists());
        self::assertNull($cache->read());
    }

    public function testWriteAndReadFreshCache(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache-test-' . uniqid('', true);

        mkdir($dir, 0700, true);

        $cache = new FileCache($dir, 'ruleset.json');

        $data = [
            'version'     => '1.0',
            '_fetched_at' => time(),
            '_ttl'        => 300,
        ];

        try {
            $cache->write($data);

            self::assertTrue($cache->exists());
            self::assertSame($data, $cache->read());
            self::assertTrue($cache->isFresh(time(), time(), 300));
            self::assertFalse($cache->isFresh(time() + 400, time(), 300));
        }
        finally {
            @unlink($dir . DIRECTORY_SEPARATOR . 'ruleset.json');
            @unlink($dir . DIRECTORY_SEPARATOR . '.wafu-cache.lock');
            @rmdir($dir);
        }
    }

    public function testReadRejectsCacheLargerThanConfiguredLimit(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache-test-' . uniqid('', true);
        mkdir($dir, 0700, true);

        $cache = new FileCache($dir, 'ruleset.json', 100);

        file_put_contents(
            $cache->path(),
            json_encode(['payload' => str_repeat('A', 200)])
        );

        self::assertNull($cache->read());

        @unlink($cache->path());
        @unlink($dir . DIRECTORY_SEPARATOR . '.wafu-cache.lock');
        @rmdir($dir);
    }

    public function testWriteRejectsOversizedPayload(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache-test-' . uniqid('', true);
        mkdir($dir, 0700, true);

        $cache = new FileCache($dir, 'ruleset.json', 100);

        $this->expectException(\RuntimeException::class);

        try {
            $cache->write(['payload' => str_repeat('A', 200)]);
        }
        finally {
            @unlink($dir . DIRECTORY_SEPARATOR . '.wafu-cache.lock');
            @rmdir($dir);
        }
    }

    public function testConstructorRejectsPathTraversalFilename(): void
    {
        $this->expectException(\RuntimeException::class);

        new FileCache('/tmp', '../ruleset.json');
    }

    public function testReadRejectsSymbolicLink(): void
    {
        if (!function_exists('symlink')) {
            self::markTestSkipped('Symbolic links are unavailable');
        }

        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache-test-' . uniqid('', true);
        mkdir($dir, 0700, true);

        $target = $dir . DIRECTORY_SEPARATOR . 'target.json';
        $link = $dir . DIRECTORY_SEPARATOR . 'ruleset.json';

        file_put_contents($target, '{"version":"1.0"}');

        if (!@symlink($target, $link)) {
            self::markTestSkipped('Unable to create symbolic link');
        }

        $cache = new FileCache($dir);

        self::assertNull($cache->read());

        @unlink($link);
        @unlink($target);
        @unlink($dir . DIRECTORY_SEPARATOR . '.wafu-cache.lock');
        @rmdir($dir);
    }

}
