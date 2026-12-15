<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Actions;

use Bespredel\Wafu\Contracts\ActionInterface;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;

final class ChallengeAction implements ActionInterface
{
    /**
     * ChallengeAction constructor.
     *
     * @param int    $statusCode Status code
     * @param string $message    Message
     * @param int    $retryAfter Retry after
     * @param bool   $terminate  Terminate
     */
    public function __construct(
        private int    $statusCode = 429,
        private string $message = 'Too many requests. Please complete the challenge.',
        private int    $retryAfter = 10,
        private bool   $terminate = false
    )
    {
    }

    /**
     * Execute action.
     *
     * @param Context $context Context instance
     *
     * @return void Challenge action
     *
     * @throws \Exception If status code is invalid
     */
    public function execute(Context $context): void
    {
        if ($this->statusCode < 100 || $this->statusCode >= 600) {
            $this->statusCode = 429;
        }

        $retryAfter = max(0, min(3600, $this->retryAfter)); // Limit to 0-3600 seconds

        $headers = [
            'Content-Type' => 'text/plain; charset=utf-8',
            'Retry-After'  => (string)$retryAfter,
        ];

        $safeMessage = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $this->message);
        if ($safeMessage === null) {
            $safeMessage = 'Too many requests. Please complete the challenge.';
        }

        $context->setAttribute(ContextKeys::RESPONSE, [
            'status'  => $this->statusCode,
            'headers' => $headers,
            'body'    => $safeMessage,
        ]);

        if ($this->terminate) {
            if (!headers_sent()) {
                http_response_code($this->statusCode);
                header('Content-Type: text/plain; charset=utf-8');
                header('Retry-After: ' . $retryAfter);
            }

            echo $safeMessage;

            exit;
        }
    }
}