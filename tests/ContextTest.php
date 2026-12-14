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

    public function testFlattenedPayloadMarksInspectionIncompleteWhenItemLimitExceeded(): void
    {
        $payload = [];

        for ($i = 0; $i < 15000; $i++) {
            $payload['item_' . $i] = 'value_' . $i;
        }

        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            $payload
        );

        $context->getFlattenedPayload();

        self::assertNotNull($context->getInspectionIncompleteReason());
        self::assertSame(
            'Maximum number of inspected items exceeded',
            $context->getInspectionIncompleteReason()
        );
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

    public function testFlattenedPayloadFailsClosedOnObjects(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            [
                'object' => new \stdClass(),
                'valid'  => 'value',
            ]
        );

        $context->getFlattenedPayload();

        self::assertSame(
            'Unsupported input value skipped',
            $context->getInspectionIncompleteReason()
        );
    }

    public function testFlattenedPayloadMarksOversizedValueAsIncomplete(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            ['payload' => str_repeat('A', 1048577)]
        );

        $context->getFlattenedPayload();

        self::assertSame(
            'Maximum input value size exceeded',
            $context->getInspectionIncompleteReason()
        );
    }

    public function testFlattenedPayloadMarksExcessiveNestingAsIncomplete(): void
    {
        $payload = 'value';

        for ($i = 0; $i < 33; $i++) {
            $payload = ['nested' => $payload];
        }

        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            ['payload' => $payload]
        );

        $context->getFlattenedPayload();

        self::assertSame(
            'Maximum input nesting depth exceeded',
            $context->getInspectionIncompleteReason()
        );
    }

    public function testFlattenedSourceIsReused(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            ['q' => 'hello', 'nested' => ['a' => 'b']]
        );

        $first = $context->flattenInput('query', $context->getQuery(), true);
        $second = $context->flattenInput('query', ['other' => 'ignored'], true);

        self::assertSame($first, $second);
        self::assertContains('hello', $first);
        self::assertNotContains('ignored', $second);
    }

    public function testIncompleteFlattenIsReused(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/'],
            ['payload' => str_repeat('A', 1048577)]
        );

        $first = $context->flattenInput('query', $context->getQuery(), true);
        $reason = $context->getInspectionIncompleteReason();
        $second = $context->flattenInput('query', ['safe' => 'x'], true);

        self::assertSame('Maximum input value size exceeded', $reason);
        self::assertSame($reason, $context->getInspectionIncompleteReason());
        self::assertSame($first, $second);
        self::assertNotContains('safe', $second);
    }
}
