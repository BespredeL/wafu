<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests\Unit\Core;

use Bespredel\Wafu\Actions\BlockAction;
use Bespredel\Wafu\Actions\LogAction;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Engine;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Modules\IpBlocklistModule;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class EngineReportModeTest extends TestCase
{
    private function makeKernel(string $actionClass): Kernel
    {
        return new Kernel([
            'enabled'                 => true,
            'mode'                    => Engine::MODE_REPORT,
            'trust_forwarded_headers' => false,
            'trusted_proxies'         => [],

            'pipeline' => ['ip_blocklist'],

            'actions' => [
                'block' => [
                    'class'     => $actionClass,
                    'status'    => 403,
                    'message'   => 'Blocked',
                    'terminate' => true,
                ],
            ],

            'patterns' => [],

            'modules' => [
                'ip_blocklist' => [
                    'class'     => IpBlocklistModule::class,
                    'enabled'   => true,
                    'blocklist' => ['1.2.3.4'],
                    'on_match'  => 'block',
                ],
            ],

            'storage' => [
                'driver' => 'array',
            ],
        ]);
    }

    private function server(): array
    {
        return [
            'REMOTE_ADDR'    => '1.2.3.4',
            'REQUEST_URI'    => '/test',
            'REQUEST_METHOD' => 'GET',
            'HTTP_HOST'      => 'example.com',
            'SERVER_PORT'    => '80',
        ];
    }

    public function test_block_action_is_not_executed_in_report_mode(): void
    {
        $kernel = $this->makeKernel(BlockAction::class);

        $result = $kernel->handleWithContext($this->server());

        $this->assertFalse($result['decision']->isBlocked());

        $this->assertTrue(
            $result['context']->getAttribute(ContextKeys::REPORT_ONLY)
        );

        $this->assertNotNull(
            $result['context']->getAttribute(ContextKeys::REPORT_DECISION)
        );

        $this->assertNull(
            $result['context']->getAttribute(ContextKeys::RESPONSE)
        );
    }

    public function test_log_action_is_executed_in_report_mode(): void
    {
        $logger = $this->createMock(LoggerInterface::class);

        $logger->expects($this->once())
            ->method('log');

        $kernel = $this->makeKernel(LogAction::class);

        $result = $kernel->handleWithContext(
            $this->server(),
            [],
            [],
            [],
            [],
            [ContextKeys::LOGGER => $logger]
        );

        $this->assertFalse($result['decision']->isBlocked());

        $this->assertTrue(
            $result['context']->getAttribute(ContextKeys::REPORT_ONLY)
        );
    }
}