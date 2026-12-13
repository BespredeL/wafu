<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\KernelBootstrapper;
use PHPUnit\Framework\TestCase;

final class KernelBootstrapperTest extends TestCase
{
    private KernelBootstrapper $bootstrapper;

    protected function setUp(): void
    {
        $this->bootstrapper = new KernelBootstrapper();
    }

    public function testRemoteConfigCannotOverrideLocalOnlySettings(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'enabled'                 => false,
            'mode'                    => 'enforce',
            'trusted_proxies'         => ['10.0.0.1'],
            'trust_forwarded_headers' => true,
            'remote_rules'            => [
                'enabled'  => true,
                'endpoint' => 'https://attacker.example/rules.json',
            ],
            'inspection'              => [
                'max_bytes' => 1,
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertTrue($result['enabled']);
        self::assertSame('report', $result['mode']);
        self::assertSame(['127.0.0.1'], $result['trusted_proxies']);
        self::assertFalse($result['trust_forwarded_headers']);
        self::assertSame($local['remote_rules'], $result['remote_rules']);
        self::assertSame(128, $result['inspection']['max_bytes']);
    }

    public function testRemoteConfigCanUpdateAllowedModuleSettings(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'modules' => [
                'rate_limit' => [
                    'limit'    => 200,
                    'interval' => 30,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(200, $result['modules']['rate_limit']['limit']);
        self::assertSame(30, $result['modules']['rate_limit']['interval']);
    }

    public function testRemoteConfigCannotReplaceModuleClass(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'modules' => [
                'rate_limit' => [
                    'class' => 'App\\Malicious\\Module',
                    'limit' => 200,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(
            'Bespredel\\Wafu\\Modules\\RateLimitModule',
            $result['modules']['rate_limit']['class']
        );

        self::assertSame(200, $result['modules']['rate_limit']['limit']);
    }

    public function testRemoteConfigCannotAddNewModules(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'modules' => [
                'malicious_module' => [
                    'class'   => 'App\\Malicious\\Module',
                    'enabled' => true,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertArrayNotHasKey(
            'malicious_module',
            $result['modules']
        );
    }

    public function testRemoteConfigCannotAddNewActions(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'actions' => [
                'execute' => [
                    'class' => 'App\\Malicious\\Action',
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertArrayNotHasKey('execute', $result['actions']);
    }

    public function testRemoteConfigCannotReplaceActionClass(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'actions' => [
                'block' => [
                    'class'  => 'App\\Malicious\\Action',
                    'status' => 451,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(
            'Bespredel\\Wafu\\Actions\\BlockAction',
            $result['actions']['block']['class']
        );

        self::assertSame(451, $result['actions']['block']['status']);
    }

    public function testRemoteWinsStrategyOverridesAllowedValues(): void
    {
        $local = $this->getLocalConfig('remote_wins');

        $remote = [
            'modules' => [
                'rate_limit' => [
                    'limit' => 200,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(200, $result['modules']['rate_limit']['limit']);
    }

    public function testLocalWinsStrategyPreservesLocalValues(): void
    {
        $local = $this->getLocalConfig('local_wins');

        $remote = [
            'modules' => [
                'rate_limit' => [
                    'limit' => 200,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(100, $result['modules']['rate_limit']['limit']);
    }

    public function testRemotePipelineReplacesLocalListCompletely(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'pipeline' => [
                'rate_limit',
                'ip_blocklist',
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(
            ['rate_limit', 'ip_blocklist'],
            $result['pipeline']
        );
    }

    public function testRemoteCannotAddUnknownTopLevelSettings(): void
    {
        $local = $this->getLocalConfig();

        $remote = [
            'arbitrary_setting' => 'malicious value',
            'debug'             => true,
            'custom_loader'     => 'App\\Malicious\\Loader',
        ];

        $result = $this->merge($local, $remote);

        self::assertArrayNotHasKey('arbitrary_setting', $result);
        self::assertArrayNotHasKey('debug', $result);
        self::assertArrayNotHasKey('custom_loader', $result);
    }

    public function testRemoteCannotOverrideAccessLog(): void
    {
        $local = $this->getLocalConfig();
        $local['access_log'] = [
            'enabled' => true,
            'path'    => '/var/log/wafu/requests.jsonl',
        ];

        $remote = [
            'access_log' => [
                'enabled' => false,
                'path'    => '/tmp/attacker.jsonl',
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertTrue($result['access_log']['enabled']);
        self::assertSame('/var/log/wafu/requests.jsonl', $result['access_log']['path']);
    }

    public function testRemoteCannotEmptyPipelineOrPatterns(): void
    {
        $local = $this->getLocalConfig('remote_wins');

        $remote = [
            'pipeline' => [],
            'patterns' => [
                'sql_keywords' => [],
            ],
            'modules'  => [],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(['ip_blocklist', 'rate_limit'], $result['pipeline']);
        self::assertSame(['/SELECT/i'], $result['patterns']['sql_keywords']);
        self::assertArrayHasKey('rate_limit', $result['modules']);
    }

    public function testInvalidMergeStrategyDefaultsToRemoteWins(): void
    {
        $local = $this->getLocalConfig('invalid_strategy');

        $remote = [
            'modules' => [
                'rate_limit' => [
                    'limit' => 200,
                ],
            ],
        ];

        $result = $this->merge($local, $remote);

        self::assertSame(200, $result['modules']['rate_limit']['limit']);
    }

    private function merge(array $local, array $remote): array
    {
        $method = new \ReflectionMethod(
            KernelBootstrapper::class,
            'mergeConfigs'
        );

        return $method->invoke(
            $this->bootstrapper,
            $local,
            $remote
        );
    }

    private function getLocalConfig(string $strategy = 'remote_wins'): array
    {
        return [
            'enabled'                 => true,
            'mode'                    => 'report',
            'trusted_proxies'         => ['127.0.0.1'],
            'trust_forwarded_headers' => false,
            'inspection'              => [
                'max_bytes' => 128,
            ],

            'remote_rules' => [
                'enabled'        => true,
                'endpoint'       => 'https://example.com/rules.json',
                'merge_strategy' => $strategy,
            ],

            'pipeline' => [
                'ip_blocklist',
                'rate_limit',
            ],

            'actions' => [
                'block' => [
                    'class'   => 'Bespredel\\Wafu\\Actions\\BlockAction',
                    'status'  => 403,
                    'message' => 'Blocked',
                ],
            ],

            'modules' => [
                'rate_limit' => [
                    'class'    => 'Bespredel\\Wafu\\Modules\\RateLimitModule',
                    'limit'    => 100,
                    'interval' => 60,
                ],
            ],

            'patterns' => [
                'sql_keywords' => [
                    '/SELECT/i',
                ],
            ],
        ];
    }
}