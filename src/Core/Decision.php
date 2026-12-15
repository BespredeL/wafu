<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

use Bespredel\Wafu\Contracts\ActionInterface;

final class Decision
{
    /**
     * Whether the request is blocked or not.
     *
     * @var bool
     */
    private bool $blocked;

    /**
     * Reason for decision.
     *
     * @var string
     */
    private string $reason;

    /**
     * Action to be executed.
     *
     * @var ActionInterface|null
     */
    private ?ActionInterface $action;

    /**
     * HTTP status code.
     *
     * @var int
     */
    private int $status;

    /**
     * HTTP headers.
     *
     * @var array
     */
    private array $headers;

    /**
     * Response body.
     *
     * @var string|null
     */
    private ?string $body;

    /**
     * Meta data.
     *
     * @var array
     */
    private array $meta;

    /**
     * Decision constructor.
     *
     * @param bool                 $blocked Whether the request is blocked or not
     * @param string               $reason  Reason for decision
     * @param ActionInterface|null $action  Action to be executed
     * @param int                  $status  HTTP status code for the decision
     * @param array                $headers HTTP headers for the decision
     * @param string|null          $body    Response body for the decision
     * @param array                $meta    Meta data for the decision
     */
    private function __construct(
        bool             $blocked,
        string           $reason = '',
        ?ActionInterface $action = null,
        int              $status = 0,
        array            $headers = [],
        ?string          $body = null,
        array            $meta = []
    )
    {
        $this->blocked = $blocked;
        $this->reason = $reason;
        $this->action = $action;
        $this->status = $status;
        $this->headers = $headers;
        $this->body = $body;
        $this->meta = $meta;
    }

    /**
     * Allow request.
     *
     * @return self Allow request
     */
    public static function allow(): self
    {
        return new self(false);
    }

    /**
     * Block request.
     *
     * @param ActionInterface $action Action to be executed
     * @param string          $reason Reason for decision
     *
     * @return self Block request
     */
    public static function block(ActionInterface $action, string $reason = 'Blocked by WAFU'): self
    {
        return new self(true, $reason, $action);
    }

    /**
     * Allow request with a custom action.
     *
     * @param ActionInterface $action Action to be executed
     * @param string          $reason Reason for decision
     *
     * @return self Allow request with a custom action
     */
    public static function action(ActionInterface $action, string $reason = ''): self
    {
        return new self(false, $reason, $action);
    }

    /**
     * Blocking with a ready-made response specification (via middleware/subscriber).
     *
     * @param ActionInterface $action  Action to be executed
     * @param string          $reason  Reason for decision
     * @param int             $status  HTTP status code for the decision
     * @param array           $headers HTTP headers for the decision
     * @param string|null     $body    Response body for the decision
     * @param array           $meta    Meta data for the decision
     *
     * @return self Blocking with a ready-made response specification
     */
    public static function blockWithResponse(
        ActionInterface $action,
        string          $reason,
        int             $status,
        array           $headers = [],
        ?string         $body = null,
        array           $meta = []
    ): self
    {
        return new self(true, $reason, $action, $status, $headers, $body, $meta);
    }

    /**
     * Check if request is blocked.
     *
     * @return bool Whether the request is blocked or not
     */
    public function isBlocked(): bool
    {
        return $this->blocked;
    }

    /**
     * Get reason for decision.
     *
     * @return string Reason for decision
     */
    public function getReason(): string
    {
        return $this->reason;
    }

    /**
     * Get action for decision.
     *
     * @return ActionInterface|null Action to be executed
     */
    public function getAction(): ?ActionInterface
    {
        return $this->action;
    }

    /**
     * Get HTTP status code.
     *
     * @return int HTTP status code for the decision
     */
    public function getStatus(): int
    {
        return $this->status;
    }

    /**
     * Get HTTP headers.
     *
     * @return array HTTP headers for the decision
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    /**
     * Get response body.
     *
     * @return string|null Response body for the decision
     */
    public function getBody(): ?string
    {
        return $this->body;
    }

    /**
     * Get meta data.
     *
     * @return array Meta data for the decision
     */
    public function getMeta(): array
    {
        return $this->meta;
    }
}