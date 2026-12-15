<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

final class ContextKeys
{
    /**
     * WAFU match key.
     *
     * @var string
     */
    public const MATCH = 'wafu.match';

    /**
     * WAFU response key.
     *
     * @var string
     */
    public const RESPONSE = 'wafu.response';

    /**
     * PSR logger key.
     *
     * @var string
     */
    public const LOGGER = 'psr_logger';

    /**
     * HTTP status code key.
     *
     * @var string
     */
    public const HTTP_STATUS_CODE = 'http_status_code';

    /**
     * WAFU report only key.
     *
     * @var string
     */
    public const REPORT_ONLY = 'wafu.report_only';

    /**
     * WAFU report decision key.
     *
     * @var string
     */
    public const REPORT_DECISION = 'wafu.report_decision';
}
