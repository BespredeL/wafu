<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests;

use Bespredel\Wafu\Core\ConfigLoader;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ConfigLoaderTest extends TestCase
{
    public function testNonPhpConfigIsRejected(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'wafu-cfg');
        self::assertNotFalse($path);
        $txt = $path . '.txt';
        rename($path, $txt);
        file_put_contents($txt, '<?php return [];');

        try {
            $this->expectException(RuntimeException::class);
            ConfigLoader::load($txt);
        }
        finally {
            @unlink($txt);
        }
    }

    public function testPhpConfigIsLoaded(): void
    {
        $path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cfg-' . uniqid('', true) . '.php';
        file_put_contents($path, '<?php return ["enabled" => true, "pipeline" => [], "modules" => [], "patterns" => [], "actions" => []];');

        try {
            $config = ConfigLoader::load($path);
            self::assertTrue($config['enabled']);
        }
        finally {
            @unlink($path);
        }
    }
}
