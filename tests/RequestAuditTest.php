<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Actions\BlockAction;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Modules\RegexMatchModule;
use PHPUnit\Framework\TestCase;

final class RequestAuditTest extends TestCase
{
    private string $directory;

    private string $path;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-audit-test-' . uniqid('', true);
        $this->path = $this->directory . DIRECTORY_SEPARATOR . 'requests.jsonl';
    }

    protected function tearDown(): void
    {
        $marks = $this->directory . DIRECTORY_SEPARATOR . 'wafu-audit-ips';
        foreach ([$this->directory, $marks] as $directory) {
            foreach (glob($directory . DIRECTORY_SEPARATOR . '*') ?: [] as $file) {
                if (is_file($file)) {
                    @unlink($file);
                }
            }
            @rmdir($directory);
        }
    }

    public function testOrdinaryClientIsNotRecorded(): void
    {
        $kernel = $this->kernel(true);

        $decision = $kernel->handle($this->server('203.0.113.10', '/comment'), ['q' => 'hello']);

        self::assertFalse($decision->isBlocked());
        self::assertFileDoesNotExist($this->path);
    }

    public function testModuleMatchStartsRecordingThatClient(): void
    {
        $kernel = $this->kernel(true);

        $blocked = $kernel->handle(
            $this->server('203.0.113.10', '/search'),
            ['q' => 'UNION SELECT 1']
        );
        self::assertTrue($blocked->isBlocked());

        $follow = $kernel->handle(
            $this->server('203.0.113.10', '/comment'),
            [],
            [
                'comment'  => 'payload the filter missed',
                'password' => 'secret-value',
            ],
            [],
            ['authorization' => 'Bearer super-secret', 'accept' => 'application/json']
        );
        self::assertFalse($follow->isBlocked());

        $other = $kernel->handle($this->server('203.0.113.20', '/comment'), ['q' => 'hello']);
        self::assertFalse($other->isBlocked());

        $lines = $this->readLines();
        self::assertCount(2, $lines);

        self::assertSame('trigger', $lines[0]['watch']);
        self::assertSame('block', $lines[0]['decision']);
        self::assertSame('203.0.113.10', $lines[0]['ip']);
        self::assertSame('UNION SELECT 1', $lines[0]['query']['q']);

        self::assertSame('follow', $lines[1]['watch']);
        self::assertSame('allow', $lines[1]['decision']);
        self::assertSame('203.0.113.10', $lines[1]['ip']);
        self::assertSame('payload the filter missed', $lines[1]['body']['comment']);
        self::assertSame('[redacted]', $lines[1]['body']['password']);
        self::assertSame('[redacted]', $lines[1]['headers']['authorization']);
        self::assertSame('application/json', $lines[1]['headers']['accept']);
    }

    public function testDisabledAuditWritesNothing(): void
    {
        $kernel = $this->kernel(false);
        $decision = $kernel->handle(
            $this->server('203.0.113.10', '/search'),
            ['q' => 'UNION SELECT 1']
        );

        self::assertTrue($decision->isBlocked());
        self::assertFileDoesNotExist($this->path);
    }

    public function testFullFileDoesNotChangeTheDecision(): void
    {
        mkdir($this->directory, 0700);
        file_put_contents($this->path, str_repeat('x', 2048));

        $kernel = $this->kernel(true, 1024);
        $decision = $kernel->handle(
            $this->server('203.0.113.10', '/search'),
            ['q' => 'UNION SELECT 1']
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame(2048, filesize($this->path));
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function readLines(): array
    {
        $raw = file_get_contents($this->path);
        self::assertIsString($raw);

        $lines = [];
        foreach (preg_split("/\r\n|\n|\r/", trim($raw)) ?: [] as $line) {
            if ($line === '') {
                continue;
            }
            $decoded = json_decode($line, true);
            self::assertIsArray($decoded);
            $lines[] = $decoded;
        }

        return $lines;
    }

    /**
     * @return array<string, string>
     */
    private function server(string $ip, string $uri): array
    {
        return [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI'    => $uri,
            'REMOTE_ADDR'    => $ip,
        ];
    }

    private function kernel(bool $enabled, int $maxFileBytes = 10485760): Kernel
    {
        return new Kernel([
            'enabled'    => true,
            'mode'       => 'enforce',
            'pipeline'   => ['sql'],
            'patterns'   => [],
            'actions'    => [
                'block' => ['class' => BlockAction::class],
            ],
            'modules'    => [
                'sql' => [
                    'class'    => RegexMatchModule::class,
                    'targets'  => ['query'],
                    'patterns' => ['/\bUNION\s+SELECT\b/i'],
                    'on_match' => 'block',
                ],
            ],
            'access_log' => [
                'enabled'        => $enabled,
                'path'           => $this->path,
                'max_file_bytes' => $maxFileBytes,
                'track_seconds'  => 3600,
            ],
        ]);
    }
}
