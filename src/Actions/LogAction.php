<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Actions;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Contracts\ReportSafeActionInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Support\RequestRedactor;
use Psr\Log\LoggerInterface;

final class LogAction implements ActionInterface, ReportSafeActionInterface
{
    /**
     * Request redactor instance.
     *
     * @var RequestRedactor Request redactor instance
     */
    private RequestRedactor $redactor;

    /**
     * LogAction constructor.
     *
     * @param string $channel Channel name
     * @param string $level   Log level
     */
    public function __construct(
        private string $channel = 'wafu',
        private string $level = 'warning'
    )
    {
        $this->redactor = new RequestRedactor();
    }

    /**
     * Execute action.
     *
     * @param Context $context Context instance
     *
     * @return void Log action
     *
     * @throws \Exception If level is invalid
     */
    public function execute(Context $context): void
    {
        $message = sprintf(
            '%s request %s from %s',
            $context->getMethod(),
            $context->getUri(),
            $context->getIp()
        );

        $payload = [
            'channel' => $this->channel,
            'level'   => $this->level,
            'ip'      => $context->getIp(),
            'method'  => $context->getMethod(),
            'uri'     => $context->getUri(),
            'headers' => $this->redactor->headers($context->getHeaders()),
            'query'   => $this->redactor->value($context->getQuery()),
            'body'    => $this->redactor->value($context->getBody()),
            'match'   => $this->redactor->value($context->getAttribute(ContextKeys::MATCH)),
        ];

        $logger = $context->getAttribute(ContextKeys::LOGGER);
        if ($logger instanceof LoggerInterface) {
            $lvl = strtolower($this->level);
            $lvl = in_array($lvl, [
                'debug',
                'info',
                'notice',
                'warning',
                'error',
                'critical',
                'alert',
                'emergency',
            ], true) ? $lvl : 'warning';

            $logger->log($lvl, $message, $payload);

            return;
        }

        $record = sprintf(
            "[%s][%s][%s] %s %s\n",
            date('Y-m-d H:i:s'),
            $this->channel,
            strtoupper($this->level),
            $message,
            json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
        );

        error_log($record);
    }
}