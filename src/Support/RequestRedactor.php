<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Support;

/**
 * Strips credentials and caps long values before anything is written to a log.
 */
final class RequestRedactor
{
    /**
     * Request redactor constructor.
     *
     * @param array $headers Headers whose values must never be written
     */
    private const SENSITIVE_HEADERS = [
        'authorization',
        'proxy-authorization',
        'cookie',
        'set-cookie',
        'x-api-key',
        'x-auth-token',
        'x-csrf-token',
        'x-xsrf-token',
    ];

    /**
     * Redact sensitive headers.
     *
     * @param array $headers  Headers to redact
     * @param int   $maxBytes Maximum bytes to redact
     *
     * @return array Redacted headers
     *
     * @throws \RuntimeException If the headers are not scalar
     */
    public function headers(array $headers, int $maxBytes = 512): array
    {
        $redacted = [];

        foreach ($headers as $name => $value) {
            if (in_array(strtolower((string)$name), self::SENSITIVE_HEADERS, true)) {
                $redacted[$name] = '[redacted]';
                continue;
            }

            $redacted[$name] = $this->value($value, $maxBytes);
        }

        return $redacted;
    }

    /**
     * Redact a value.
     *
     * @param mixed $value    Value to redact
     * @param int   $maxBytes Maximum bytes to redact
     * @param bool  $force    True if the value should be redacted, false otherwise
     *
     * @return mixed Redacted value
     */
    public function value(mixed $value, int $maxBytes = 512, bool $force = false): mixed
    {
        if ($force) {
            return '[redacted]';
        }

        if (is_array($value)) {
            $redacted = [];
            foreach ($value as $key => $item) {
                $sensitive = is_string($key) && preg_match(
                        '/(?:pass(?:word)?|secret|token|authorization|api[_-]?key|cookie|session|phpsessid)/i',
                        $key
                    ) === 1;
                $redacted[$key] = $this->value($item, $maxBytes, $sensitive);
            }

            return $redacted;
        }

        if (is_string($value) && strlen($value) > $maxBytes) {
            return substr($value, 0, $maxBytes) . '...';
        }

        if (is_object($value) || is_resource($value)) {
            return '[unsupported]';
        }

        return $value;
    }
}
