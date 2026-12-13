<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Contracts;

/**
 * Marker interface for actions that are safe to execute in report mode.
 *
 * Actions implementing this interface must not block, terminate the request,
 * modify the HTTP response or perform other disruptive operations.
 */
interface ReportSafeActionInterface
{
}