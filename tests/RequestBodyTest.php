<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Http\RequestBody;
use PHPUnit\Framework\TestCase;

final class RequestBodyTest extends TestCase
{
    public function testJsonBodyIsDecoded(): void
    {
        $body = RequestBody::build(
            [],
            '{"q":"<div onmouseover=alert(1)>"}',
            'application/json; charset=utf-8'
        );

        self::assertSame('<div onmouseover=alert(1)>', $body['q']);
    }

    public function testInvalidJsonIsKeptRaw(): void
    {
        $body = RequestBody::build([], '{not-json', 'application/json');

        self::assertSame('{not-json', $body['_raw']);
    }

    public function testUploadNamesAreIncluded(): void
    {
        $names = RequestBody::collectFileNames([
            'avatar' => [
                'name'     => '../etc/passwd',
                'type'     => 'text/plain',
                'tmp_name' => '/tmp/php123',
                'error'    => 0,
                'size'     => 10,
            ],
        ]);

        $body = RequestBody::build(['title' => 'photo'], '', 'multipart/form-data', $names);

        self::assertSame(['../etc/passwd'], $body['_files']);
        self::assertArrayNotHasKey('_raw', $body);
    }

    public function testFormBodyDoesNotNeedTheRawBytes(): void
    {
        $names = ['../etc/passwd'];
        $withRaw = RequestBody::build(
            ['title' => 'photo'],
            'raw-file-bytes',
            'multipart/form-data; boundary=abc',
            $names
        );
        $withoutRaw = RequestBody::build(
            ['title' => 'photo'],
            '',
            'multipart/form-data; boundary=abc',
            $names
        );

        self::assertSame($withRaw, $withoutRaw);
        self::assertSame('photo', $withoutRaw['title']);
        self::assertSame($names, $withoutRaw['_files']);
        self::assertFalse(RequestBody::shouldReadRaw('multipart/form-data; boundary=abc'));
        self::assertFalse(RequestBody::shouldReadRaw('application/x-www-form-urlencoded'));
        self::assertTrue(RequestBody::shouldReadRaw('application/json'));
        self::assertTrue(RequestBody::shouldReadRaw(null));
    }

    public function testDecodedJsonAttackIsBlockedByKernel(): void
    {
        $kernel = new Kernel(__DIR__ . '/../src/config/wafu.php');
        $body = RequestBody::build(
            [],
            '{"q":"UNION SELECT 1 FROM users"}',
            'application/json'
        );

        $decision = $kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api'],
            [],
            $body
        );

        self::assertTrue($decision->isBlocked());
    }

    public function testUploadTraversalIsBlockedByKernel(): void
    {
        $kernel = new Kernel(__DIR__ . '/../src/config/wafu.php');
        $body = RequestBody::build(
            [],
            '',
            'multipart/form-data',
            RequestBody::collectFileNames([
                'file' => ['name' => '../../etc/passwd'],
            ])
        );

        $decision = $kernel->handle(
            ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/upload'],
            [],
            $body
        );

        self::assertTrue($decision->isBlocked());
    }
}
