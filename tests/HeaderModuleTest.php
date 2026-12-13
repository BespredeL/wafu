<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Actions\BlockAction;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Modules\HeaderModule;
use PHPUnit\Framework\TestCase;

final class HeaderModuleTest extends TestCase
{
    public function testOversizedHeaderCausesFailClosedDecision(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => str_repeat('A', 1048577)]
        );

        $module = new HeaderModule(
            ['User-Agent'],
            ['/bot/i'],
            new BlockAction()
        );

        $decision = $module->handle($context);

        self::assertNotNull($decision);
        self::assertTrue($decision->isBlocked());
        self::assertSame('Request inspection incomplete', $decision->getReason());

        self::assertSame('Maximum input value size exceeded', $context->getInspectionIncompleteReason());
    }

    public function testNormalUserAgentDoesNotCauseFalsePositive(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => 'Mozilla/5.0']
        );

        $module = new HeaderModule(
            ['User-Agent'],
            ['/bot/i'],
            new BlockAction()
        );

        $decision = $module->handle($context);

        self::assertNull($decision);
        self::assertNull($context->getInspectionIncompleteReason());
    }

    public function testSuspiciousUserAgentIsStillDetected(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => 'SomeBadBot/1.0']
        );

        $module = new HeaderModule(
            ['User-Agent'],
            ['/bot/i'],
            new BlockAction()
        );

        $decision = $module->handle($context);

        self::assertNotNull($decision);
        self::assertTrue($decision->isBlocked());
        self::assertSame('Suspicious header detected', $decision->getReason());
    }

    public function testPcreFailureIsFailClosed(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            [],
            ['User-Agent' => str_repeat('a', 32) . 'X']
        );

        $module = new HeaderModule(
            ['User-Agent'],
            ['/(a+)+$/'],
            new BlockAction()
        );

        $decision = $module->handle($context);

        self::assertNotNull($decision);
        self::assertTrue($decision->isBlocked());
        self::assertSame('Regular expression inspection failed', $decision->getReason());
    }
}
