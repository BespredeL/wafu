<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use Bespredel\Wafu\Contracts\ModuleInterface;
use Bespredel\Wafu\Contracts\ReportSafeActionInterface;
use Bespredel\Wafu\Registry\ModuleRegistry;

final class Engine
{
    /**
     * Mode of operation: enforce (block) or report (audit only).
     *
     * @var string
     */
    public const MODE_ENFORCE = 'enforce';

    /**
     * Mode of operation: report (audit only).
     *
     * @var string
     */
    public const MODE_REPORT = 'report';

    /**
     * Module registry.
     *
     * @var ModuleRegistry
     */
    private ModuleRegistry $moduleRegistry;

    /**
     * Pipeline of modules to be executed.
     *
     * @var array
     */
    private array $pipeline;

    /**
     * Mode of operation.
     *
     * @var string
     */
    private string $mode;

    /**
     * Engine constructor.
     *
     * @param ModuleRegistry $moduleRegistry Module registry
     * @param array          $pipeline       Pipeline of modules to be executed
     * @param string         $mode           Mode of operation
     */
    public function __construct(
        ModuleRegistry $moduleRegistry,
        array          $pipeline,
        string         $mode = self::MODE_ENFORCE
    )
    {
        $this->moduleRegistry = $moduleRegistry;
        $this->pipeline = $pipeline;
        $this->mode = $mode;
    }

    /**
     * Get the configured pipeline.
     *
     * @return array Pipeline of modules to be executed
     */
    public function getPipeline(): array
    {
        return $this->pipeline;
    }

    /**
     * Run WAFU engine with optional module filter.
     *
     * When $only is non-empty, only modules whose names are listed (or whose
     * short aliases match) are executed. Order follows the configured pipeline.
     *
     * @param Context  $context WAFU context
     * @param string[] $only    If non-empty, restrict execution to these module names/aliases
     *
     * @return Decision WAFU decision
     *
     * @throws \ReflectionException
     */
    public function run(Context $context, array $only = []): Decision
    {
        $pipeline = $only !== []
            ? $this->filterPipeline($only)
            : $this->pipeline;

        foreach ($pipeline as $moduleName) {
            $module = $this->moduleRegistry->get($moduleName);
            if (!$module instanceof ModuleInterface) {
                continue;
            }

            $decision = $module->handle($context);
            if ($decision === null) {
                continue;
            }

            if ($decision->isBlocked()) {
                if ($this->mode === self::MODE_REPORT) {
                    $this->recordReportDecision($context, $decision);

                    // Only explicitly report-safe actions may run.
                    $this->executeAction($decision, $context);

                    // Report mode must never block the request.
                    return Decision::allow();
                }

                $this->executeAction($decision, $context);

                return $decision;
            }

            // Non-blocking decisions may also contain disruptive actions.
            // In report mode, execute only explicitly safe actions.
            $this->executeAction($decision, $context);
        }

        return Decision::allow();
    }

    /**
     * Execute an action according to the current operating mode.
     *
     * @param Decision $decision WAFU decision.
     * @param Context  $context  WAFU context.
     *
     * @return void Execute action
     */
    private function executeAction(Decision $decision, Context $context): void
    {
        $action = $decision->getAction();

        if ($action === null) {
            return;
        }

        if ($this->mode === self::MODE_REPORT && !$action instanceof ReportSafeActionInterface) {
            return;
        }

        $action->execute($context);
    }

    /**
     * Store information about a detected blocking decision.
     *
     * @param Context  $context  WAFU context.
     * @param Decision $decision WAFU decision.
     *
     * @return void Record report decision
     */
    private function recordReportDecision(Context $context, Decision $decision): void
    {
        $context->setAttribute(ContextKeys::REPORT_ONLY, true);

        $context->setAttribute(ContextKeys::REPORT_DECISION, [
            'reason'  => $decision->getReason(),
            'status'  => $decision->getStatus(),
            'headers' => $decision->getHeaders(),
            'meta'    => $decision->getMeta(),
        ]);
    }

    /**
     * Filter the configured pipeline to only include the specified modules.
     *
     * Accepts both fully-qualified class names and short snake_case aliases
     * (e.g. "ip_blocklist" matches any pipeline entry whose class basename,
     * when converted to snake_case, equals the alias).
     *
     * @param string[] $only Modules to filter
     *
     * @return string[] Filtered modules
     */
    private function filterPipeline(array $only): array
    {
        $normalised = array_map('strtolower', $only);

        return array_values(array_filter(
            $this->pipeline,
            static function (string $entry) use ($normalised): bool {
                $lowerEntry = strtolower($entry);

                if (in_array($lowerEntry, $normalised, true)) {
                    return true;
                }

                $basename = strpos($entry, '\\') !== false
                    ? substr($entry, strrpos($entry, '\\') + 1)
                    : $entry;

                $snakeCase = strtolower((string)preg_replace('/(?<!^)[A-Z]/', '_$0', $basename));

                if (in_array($snakeCase, $normalised, true)) {
                    return true;
                }

                $short = (string)preg_replace('/_module$/', '', $snakeCase);
                if (in_array($short, $normalised, true)) {
                    return true;
                }

                $entryShort = (string)preg_replace('/_module$/', '', $lowerEntry);
                foreach ($normalised as $target) {
                    $targetShort = (string)preg_replace('/_module$/', '', $target);
                    if ($entryShort === $targetShort) {
                        return true;
                    }
                }

                return false;
            }
        ));
    }
}