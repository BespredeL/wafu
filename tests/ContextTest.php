<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\Context;
use PHPUnit\Framework\TestCase;

final class ContextTest extends TestCase
{
    public function testResolveIpUsesForwardedHeadersForTrustedProxy(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '10.0.0.10'],
            [],
            [],
            [],
            ['x-forwarded-for' => '203.0.113.20, 10.0.0.10'],
            ['10.0.0.0/8'],
            true
        );

        self::assertSame('203.0.113.20', $context->getIp());
    }

    public function testFlattenedPayloadCollectsNestedValues(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/x'],
            ['a' => ['b' => '1']],
            ['payload' => ['v' => '2']],
            ['cookie' => '3']
        );

        self::assertSame(['1', '2', '3'], $context->getFlattenedPayload());
    }


    public function testFlattenedPayloadRespectsMaximumItemCount(): void
    {
        $payload = [];

        for ($i = 0; $i < 15000; $i++) {
            $payload['item_' . $i] = 'value_' . $i;
        }

        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            $payload
        );

        $flattened = $context->getFlattenedPayload();

        self::assertCount(10000, $flattened);
    }

    public function testFlattenedPayloadPreservesFullValue(): void
    {
        $value = str_repeat('A', 10000);

        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            ['value' => $value]
        );

        $flattened = $context->getFlattenedPayload();

        self::assertCount(1, $flattened);
        self::assertSame($value, $flattened[0]);
        self::assertSame(10000, strlen($flattened[0]));
    }

    public function testFlattenedPayloadDoesNotConvertObjectsToStrings(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            [
                'object' => new \stdClass(),
                'valid'  => 'value',
            ]
        );

        self::assertSame(['value'], $context->getFlattenedPayload());
    }

}
