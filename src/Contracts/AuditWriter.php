<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Contracts;

interface AuditWriter
{
    /**
     * Store one already-redacted audit record.
     *
     * Keys: ts, phase, watch, decision, reason, ip, method, uri, status,
     * headers, query, body, cookies, match.
     * A thrown exception is caught by the firewall and does not change the decision.
     *
     * @param array $record Record to store
     *
     * @return void Store one already-redacted audit record
     */
    public function write(array $record): void;
}
