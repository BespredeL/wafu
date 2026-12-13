<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Actions\BlockAction;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Modules\HeaderModule;
use Bespredel\Wafu\Modules\RegexMatchModule;
use PHPUnit\Framework\TestCase;

final class InspectionLimitsTest extends TestCase
{
    public function testConfiguredByteLimitFailsClosedWithoutTruncating(): void
    {
        $kernel = $this->kernel(
            ['max_bytes' => 32],
            [
                'sql' => [
                    'class'    => RegexMatchModule::class,
                    'targets'  => ['body'],
                    'patterns' => ['/\bUNION\s+SELECT\b/i'],
                    'on_match' => 'block',
                    'reason'   => 'SQL injection detected',
                ],
            ],
            ['sql']
        );

        $oversized = $kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => str_repeat('A', 32) . ' UNION SELECT 1']
        );

        self::assertTrue($oversized->isBlocked());
        self::assertSame('Request inspection incomplete', $oversized->getReason());

        $visible = $kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => 'UNION SELECT 1']
        );

        self::assertTrue($visible->isBlocked());
        self::assertSame('SQL injection detected', $visible->getReason());
    }

    public function testConfiguredPcreMatchLimitFailsClosed(): void
    {
        $attack = str_repeat('a', 12) . 'X';

        $limited = $this->kernel(
            [
                'pcre_match_limit' => 10,
                'pcre_depth_limit' => 10,
            ],
            [
                'headers' => [
                    'class'    => HeaderModule::class,
                    'headers'  => ['User-Agent'],
                    'patterns' => ['/(a+)+$/'],
                    'on_match' => 'block',
                ],
            ],
            ['headers']
        )->handle(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => $attack]
        );

        self::assertTrue($limited->isBlocked());
        self::assertSame('Regular expression inspection failed', $limited->getReason());

        $defaults = $this->kernel(
            [],
            [
                'headers' => [
                    'class'    => HeaderModule::class,
                    'headers'  => ['User-Agent'],
                    'patterns' => ['/(a+)+$/'],
                    'on_match' => 'block',
                ],
            ],
            ['headers']
        )->handle(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => $attack]
        );

        self::assertFalse($defaults->isBlocked());
    }

    /**
     * @param array $inspection
     * @param array $modules
     * @param array $pipeline
     */
    private function kernel(array $inspection, array $modules, array $pipeline): Kernel
    {
        return new Kernel([
            'enabled'    => true,
            'mode'       => 'enforce',
            'pipeline'   => $pipeline,
            'patterns'   => [],
            'actions'    => [
                'block' => [
                    'class' => BlockAction::class,
                ],
            ],
            'modules'    => $modules,
            'inspection' => $inspection,
        ]);
    }
}
