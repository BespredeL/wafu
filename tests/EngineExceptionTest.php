<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Tests\Unit\Core;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Contracts\ReportSafeActionInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\Engine;
use Bespredel\Wafu\Core\Kernel;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EngineExceptionTest extends TestCase
{
    private function makeKernel(string $mode, string $moduleClass): Kernel
    {
        return new Kernel([
            'enabled' => true,
            'mode'    => $mode,

            'trusted_proxies'         => [],
            'trust_forwarded_headers' => false,

            'pipeline' => ['test_module'],

            'actions'  => [],
            'patterns' => [],

            'modules' => [
                'test_module' => [
                    'class' => $moduleClass,
                ],
            ],
        ]);
    }

    private function server(): array
    {
        return [
            'REMOTE_ADDR'    => '127.0.0.1',
            'REQUEST_URI'    => '/test',
            'REQUEST_METHOD' => 'GET',
            'HTTP_HOST'      => 'example.com',
            'SERVER_PORT'    => '80',
        ];
    }

    public function test_module_exception_is_propagated_in_enforce_mode(): void
    {
        $kernel = $this->makeKernel(
            Engine::MODE_ENFORCE,
            ThrowingModule::class
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Module execution failed');

        $kernel->handle($this->server());
    }

    public function test_module_exception_is_propagated_in_report_mode(): void
    {
        $kernel = $this->makeKernel(
            Engine::MODE_REPORT,
            ThrowingModule::class
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Module execution failed');

        $kernel->handle($this->server());
    }

    public function test_action_exception_is_propagated_in_enforce_mode(): void
    {
        $kernel = $this->makeKernel(
            Engine::MODE_ENFORCE,
            ThrowingActionModule::class
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Action execution failed');

        $kernel->handle($this->server());
    }

    public function test_report_safe_action_exception_is_propagated_in_report_mode(): void
    {
        $kernel = $this->makeKernel(
            Engine::MODE_REPORT,
            ThrowingReportSafeActionModule::class
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Report action execution failed');

        $kernel->handle($this->server());
    }
}

/**
 * Test module that always throws an exception.
 */
final class ThrowingModule implements ModuleInterface
{
    public function handle(Context $context): ?Decision
    {
        throw new RuntimeException('Module execution failed');
    }
}

/**
 * Test module that returns a blocking decision with a throwing action.
 */
final class ThrowingActionModule implements ModuleInterface
{
    public function handle(Context $context): ?Decision
    {
        return Decision::block(new ThrowingAction());
    }
}

/**
 * Test action that always throws an exception.
 */
final class ThrowingAction implements ActionInterface
{
    public function execute(Context $context): void
    {
        throw new RuntimeException('Action execution failed');
    }
}

/**
 * Test module that returns a blocking decision with a report-safe action.
 */
final class ThrowingReportSafeActionModule implements ModuleInterface
{
    public function handle(Context $context): ?Decision
    {
        return Decision::block(new ThrowingReportSafeAction());
    }
}

/**
 * Report-safe test action that throws an exception.
 */
final class ThrowingReportSafeAction implements ActionInterface, ReportSafeActionInterface
{
    public function execute(Context $context): void
    {
        throw new RuntimeException('Report action execution failed');
    }
}