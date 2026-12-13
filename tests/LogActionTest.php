<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Actions\LogAction;
use Bespredel\Wafu\Core\Context;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

final class LogActionTest extends TestCase
{
    public function testSecretsAreRedacted(): void
    {
        $logger = new class extends AbstractLogger {
            public array $context = [];

            public function log($level, $message, array $context = []): void
            {
                $this->context = $context;
            }
        };

        $context = new Context(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/login'],
            ['token' => 'query-secret'],
            ['password' => 'body-secret', 'username' => 'ada'],
            [],
            [
                'authorization' => 'Bearer super-secret',
                'cookie'        => 'session=abc',
                'accept'        => 'application/json',
            ]
        );
        $context->setAttribute(\Bespredel\Wafu\Core\ContextKeys::LOGGER, $logger);

        (new LogAction())->execute($context);

        self::assertSame('[redacted]', $logger->context['headers']['authorization']);
        self::assertSame('[redacted]', $logger->context['headers']['cookie']);
        self::assertSame('application/json', $logger->context['headers']['accept']);
        self::assertSame('[redacted]', $logger->context['body']['password']);
        self::assertSame('ada', $logger->context['body']['username']);
        self::assertSame('[redacted]', $logger->context['query']['token']);
    }
}
