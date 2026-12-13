<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\Net;
use PHPUnit\Framework\TestCase;

final class IpResolutionTest extends TestCase
{
    public function testSpoofedXffIsIgnoredWhenBehindTrustedProxy(): void
    {
        // 10.0.0.1 is the trusted reverse proxy
        // 198.51.100.5 is the real client IP appended by proxy
        // 203.0.113.99 is the attacker's fake spoofed header
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '10.0.0.1'],
            [],
            [],
            [],
            ['x-forwarded-for' => '203.0.113.99, 198.51.100.5'],
            ['10.0.0.0/8'],
            true
        );

        self::assertSame('198.51.100.5', $context->getIp());
    }

    public function testUntrustedProxyDoesNotTrustXff(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '192.0.2.1'],
            [],
            [],
            [],
            ['x-forwarded-for' => '198.51.100.5'],
            ['10.0.0.0/8'],
            true // trust enabled, but REMOTE_ADDR is not in trustedProxies
        );

        self::assertSame('192.0.2.1', $context->getIp());
    }

    public function testSpoofedCloudflareHeaderDoesNotOverrideForwardedFor(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '10.0.0.1'],
            [],
            [],
            [],
            [
                'cf-connecting-ip' => '8.8.8.8',
                'x-real-ip'        => '1.1.1.1',
                'x-forwarded-for'  => '203.0.113.99, 198.51.100.5',
            ],
            ['10.0.0.0/8'],
            true
        );

        self::assertSame('198.51.100.5', $context->getIp());
    }

    public function testSpoofedSingleIpHeadersAreIgnoredWithoutForwardedFor(): void
    {
        $context = new Context(
            ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '10.0.0.1'],
            [],
            [],
            [],
            [
                'cf-connecting-ip' => '8.8.8.8',
                'x-real-ip'        => '1.1.1.1',
            ],
            ['10.0.0.0/8'],
            true
        );

        self::assertSame('10.0.0.1', $context->getIp());
    }

    public function testLocalhostIsInternal(): void
    {
        self::assertTrue(Net::isInternalHost('localhost'));
        self::assertTrue(Net::isInternalHost('127.0.0.1'));
        self::assertTrue(Net::isInternalHost('::1'));
    }

    public function testPrivateIpIsInternal(): void
    {
        self::assertTrue(Net::isInternalIp('10.0.0.1'));
        self::assertTrue(Net::isInternalIp('192.168.1.1'));
        self::assertTrue(Net::isInternalIp('172.16.0.1'));
        self::assertTrue(Net::isInternalIp('fc00::1'));
    }

    public function testPublicIpIsNotInternal(): void
    {
        self::assertFalse(Net::isInternalIp('8.8.8.8'));
        self::assertFalse(Net::isInternalIp('2606:4700:4700::1111'));
    }

    public function testUnsafeUrlIsRejected(): void
    {
        self::assertFalse(Net::isSafeExternalUrl('http://127.0.0.1'));
        self::assertFalse(Net::isSafeExternalUrl('http://localhost'));
        self::assertFalse(Net::isSafeExternalUrl('file:///etc/passwd'));
        self::assertFalse(Net::isSafeExternalUrl('http://user:pass@example.com'));
    }
}
