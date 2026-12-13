<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\Kernel;
use PHPUnit\Framework\TestCase;

final class PatternModuleTest extends TestCase
{
    private Kernel $kernel;

    protected function setUp(): void
    {
        $this->kernel = new Kernel(__DIR__ . '/../src/config/wafu.php');
    }

    public function testTruncationBypassIsPrevented(): void
    {
        // 12000 harmless bytes followed by an attack
        $paddedAttack = str_repeat('A', 12000) . ' UNION SELECT 1,2,3 FROM users';

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $paddedAttack]
        );

        self::assertTrue($decision->isBlocked(), 'Attack after 12KB padding must be detected and blocked');
    }

    public function testAttacksInParameterKeysAreDetected(): void
    {
        // Attack payload is in the key, not the value
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            ['UNION SELECT 1 FROM users' => 'value']
        );

        self::assertTrue($decision->isBlocked(), 'Attack inside query parameter key must be detected');
    }

    public function testLegitimateWordsDoNotTriggerFalsePositives(): void
    {
        // Common phrases containing "select", "update", "delete", "drop" should NOT be blocked
        $safeTexts = [
            'Please select an option from the list',
            'I want to update my profile information',
            'Delete my old comments please',
            'Price drop alert for subscribers',
            'Note: font-weight: bold; color: red;',
        ];

        foreach ($safeTexts as $text) {
            $decision = $this->kernel->handle(
                ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/comment'],
                [],
                ['comment' => $text]
            );

            self::assertFalse($decision->isBlocked(), sprintf('Legitimate phrase "%s" should not be blocked', $text));
        }
    }

    public function testCookiesWithSemicolonAndPipeDoNotTriggerRce(): void
    {
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'],
            [],
            [],
            ['session_token' => 'abc123xyz;expires=tomorrow;theme=dark|compact']
        );

        self::assertFalse($decision->isBlocked(), 'Legitimate cookie with ; and | should not be blocked as RCE');
    }


    public function testAttackBeyondPreviousInspectionLimitIsDetected(): void
    {
        // Attack is placed beyond the previous 64 KB inspection limit,
        // but not inside the previously inspected trailing 4 KB.
        $payload = str_repeat('A', 70000)
            . ' UNION SELECT 1,2,3 FROM users'
            . str_repeat('B', 10000);

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $payload]
        );

        self::assertTrue($decision->isBlocked(), 'Attack beyond the previous inspection limit must be detected');
    }

    public function testAttackAtEndOfVeryLongValueIsDetected(): void
    {
        $payload = str_repeat('A', 100000)
            . ' UNION SELECT 1,2,3 FROM users';

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $payload]
        );

        self::assertTrue($decision->isBlocked(), 'Attack at the end of a very long value must be detected');
    }

    public function testOversizedUriCausesFailClosedDecision(): void
    {
        $uri = '/' . str_repeat('a', 1048576);

        $decision = $this->kernel->handle(
            [
                'REQUEST_METHOD' => 'GET',
                'REQUEST_URI'    => $uri,
            ]
        );

        self::assertTrue($decision->isBlocked(), 'Oversized URI must cause a fail-closed decision');
    }

    public function testNormalUriDoesNotCauseFalsePositive(): void
    {
        $decision = $this->kernel->handle(
            [
                'REQUEST_METHOD' => 'GET',
                'REQUEST_URI'    => '/products/search?page=1',
            ]
        );

        self::assertFalse($decision->isBlocked(), 'Normal URI must not be blocked');
    }

    public function testNormalHeadersDoNotCauseFalsePositive(): void
    {
        $decision = $this->kernel->handle(
            [
                'REQUEST_METHOD' => 'GET',
                'REQUEST_URI'    => '/',
            ],
            [],
            [],
            [],
            [
                'User-Agent'      => 'Mozilla/5.0',
                'Accept'          => 'text/html,application/json',
                'Accept-Language' => 'ru-RU,ru;q=0.9',
            ]
        );

        self::assertFalse($decision->isBlocked(), 'Normal HTTP headers must not be blocked');
    }

    public function testCommentHashInsideOrdinaryTextIsNotSqlInjection(): void
    {
        foreach (['C#', '#deal', 'use the #channel'] as $text) {
            $decision = $this->kernel->handle(
                ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/comment'],
                [],
                ['comment' => $text]
            );

            self::assertFalse($decision->isBlocked(), sprintf('"%s" must not be treated as SQL', $text));
        }
    }

    public function testSqlCommentAndUnionBypassAreBlocked(): void
    {
        foreach (["admin' #", 'UNION/**/SELECT 1', '1 UNION SELECT password FROM users'] as $text) {
            $decision = $this->kernel->handle(
                ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/search'],
                ['q' => $text]
            );

            self::assertTrue($decision->isBlocked(), sprintf('"%s" must be blocked', $text));
        }
    }

    public function testEventHandlerXssIsBlocked(): void
    {
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/comment'],
            [],
            ['html' => '<div onmouseover=alert(1)>']
        );

        self::assertTrue($decision->isBlocked());
    }

    public function testOrdinaryJavascriptIsNotRemoteCodeExecution(): void
    {
        foreach (['fetch("/api")', '$(document).ready(function () {})', '${user}'] as $text) {
            $decision = $this->kernel->handle(
                ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/comment'],
                [],
                ['code' => $text]
            );

            self::assertFalse($decision->isBlocked(), sprintf('"%s" must not be treated as RCE', $text));
        }
    }

    public function testCommandSubstitutionIsBlocked(): void
    {
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => '$(whoami)']
        );

        self::assertTrue($decision->isBlocked());
    }

    public function testAttackInTheMiddleOfALongValueIsMatched(): void
    {
        $payload = str_repeat('A', 400000)
            . ' UNION SELECT 1,2,3 FROM users'
            . str_repeat('B', 400000);

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $payload]
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('SQL injection detected', $decision->getReason());
    }

    public function testAttackAtTheEndOfAMaxSizedValueIsMatched(): void
    {
        $attack = ' UNION SELECT 1,2,3 FROM users';
        $payload = str_repeat('A', 1048576 - strlen($attack)) . $attack;

        self::assertSame(1048576, strlen($payload));

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $payload]
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('SQL injection detected', $decision->getReason());
    }

    public function testAttackPastTheInspectionCapCannotBypass(): void
    {
        $payload = str_repeat('A', 1048576) . ' UNION SELECT 1,2,3 FROM users';

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => $payload]
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('Request inspection incomplete', $decision->getReason());
    }

    public function testAttackPastTheItemCapCannotBypass(): void
    {
        $query = [];
        for ($i = 0; $i < 10001; $i++) {
            $query['k' . $i] = 'safe';
        }
        $query['k10000'] = ' UNION SELECT 1,2,3 FROM users';

        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/search'],
            $query
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('Request inspection incomplete', $decision->getReason());
    }

    public function testBacktrackExhaustionFailsClosed(): void
    {
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/search'],
            [],
            ['q' => str_repeat('select x ', 80000)]
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('Regular expression inspection failed', $decision->getReason());
    }

    public function testObjectPayloadCannotBypassInspection(): void
    {
        $decision = $this->kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/upload'],
            [],
            ['file' => new \stdClass()]
        );

        self::assertTrue($decision->isBlocked());
        self::assertSame('Request inspection incomplete', $decision->getReason());
    }
}
