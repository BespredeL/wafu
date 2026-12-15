<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

final class Context
{
    /**
     * Client IP address.
     *
     * @var string
     */
    private string $ip;

    /**
     * HTTP method.
     *
     * @var string
     */
    private string $method;

    /**
     * Requested URI.
     *
     * @var string|mixed
     */
    private string $uri;

    /**
     * HTTP headers.
     *
     * @var array
     */
    private array $headers = [];

    /**
     * Query parameters.
     *
     * @var array
     */
    private array $query = [];

    /**
     * Request body.
     *
     * @var array
     */
    private array $body = [];

    /**
     * Cookies.
     *
     * @var array
     */
    private array $cookies = [];

    /**
     * Attributes.
     *
     * @var array
     */
    private array $attributes = [];

    /**
     * Cached flattened payload
     *
     * @var array|null
     */
    private ?array $cachedFlattenedPayload = null;

    /**
     * Flattened query, body, and cookies, keyed by source and whether keys are included.
     *
     * @var array
     */
    private array $flattenedSources = [];

    /**
     * Cached payload
     *
     * @var array|null
     */
    private ?array $cachedPayload = null;

    /**
     * Inspection failure reason.
     *
     * @var string|null
     */
    private ?string $inspectionIncompleteReason = null;

    /**
     * Active inspection bounds.
     *
     * @var InspectionLimits
     */
    private InspectionLimits $limits;

    /**
     * Context constructor.
     *
     * @param array                 $server                $_SERVER or adapted array
     * @param array                 $query                 $_GET
     * @param array                 $body                  $_POST / parsed body
     * @param array                 $cookies               $_COOKIE
     * @param array                 $headers               HTTP headers
     * @param array                 $trustedProxies        CIDR/IP list of trusted proxies
     * @param bool                  $trustForwardedHeaders whether to trust X-Forwarded-For (only if REMOTE_ADDR is in trustedProxies)
     * @param array                 $attributes            Initial context attributes
     * @param InspectionLimits|null $limits                Inspection bounds. Null uses the defaults.
     */
    public function __construct(
        array             $server,
        array             $query = [],
        array             $body = [],
        array             $cookies = [],
        array             $headers = [],
        array             $trustedProxies = [],
        bool              $trustForwardedHeaders = false,
        array             $attributes = [],
        ?InspectionLimits $limits = null
    )
    {
        $this->limits = $limits ?? InspectionLimits::defaults();
        $this->method = strtoupper($server['REQUEST_METHOD'] ?? 'GET');
        $this->uri = $server['REQUEST_URI'] ?? '/';

        $this->query = $query;
        $this->body = $body;
        $this->cookies = $cookies;
        $this->attributes = $attributes;

        $rawHeaders = $headers ?: self::extractHeaders($server);
        $normalized = [];
        foreach ($rawHeaders as $name => $val) {
            $normalized[strtolower((string)$name)] = (string)$val;
        }
        $this->headers = $normalized;

        $this->ip = self::resolveIp(
            $server,
            $this->headers,
            $trustedProxies,
            $trustForwardedHeaders
        );
    }

    /**
     * Get client IP address.
     *
     * @return string Client IP address
     */
    public function getIp(): string
    {
        return $this->ip;
    }

    /**
     * Get HTTP method.
     *
     * @return string HTTP method
     */
    public function getMethod(): string
    {
        return $this->method;
    }

    /**
     * Get requested URI.
     *
     * @return string Requested URI
     */
    public function getUri(): string
    {
        return $this->uri;
    }

    /**
     * Get HTTP headers.
     *
     * @return array HTTP headers
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    /**
     * Get HTTP header value.
     *
     * @param string $name
     *
     * @return string|null HTTP header value
     */
    public function getHeader(string $name): ?string
    {
        $key = strtolower($name);
        return $this->headers[$key] ?? null;
    }

    /**
     * Get query parameters.
     *
     * @return array Query parameters
     */
    public function getQuery(): array
    {
        return $this->query;
    }

    /**
     * Get request body.
     *
     * @return array Request body
     */
    public function getBody(): array
    {
        return $this->body;
    }

    /**
     * Get cookies.
     *
     * @return array Cookies
     */
    public function getCookies(): array
    {
        return $this->cookies;
    }

    /**
     * Get merged query, body and cookies.
     *
     * @return array Merged query, body and cookies
     */
    public function getPayload(): array
    {
        if ($this->cachedPayload !== null) {
            return $this->cachedPayload;
        }

        return $this->cachedPayload = array_merge_recursive($this->query, $this->body, $this->cookies);
    }

    /**
     * Get flattened payload.
     *
     * @param bool $includeKeys
     *
     * @return array Flattened payload
     */
    public function getFlattenedPayload(bool $includeKeys = false): array
    {
        if (!$includeKeys && $this->cachedFlattenedPayload !== null) {
            return $this->cachedFlattenedPayload;
        }

        $result = [];
        foreach (['query' => $this->query, 'body' => $this->body, 'cookies' => $this->cookies] as $name => $source) {
            foreach ($this->flattenInput($name, $source, $includeKeys) as $value) {
                $result[] = $value;
            }

            if ($this->inspectionIncompleteReason !== null) {
                break;
            }
        }

        if (!$includeKeys && $this->inspectionIncompleteReason === null) {
            $this->cachedFlattenedPayload = $result;
        }

        return $result;
    }

    /**
     * Flatten one request source once per request.
     *
     * Later modules reuse the list, including when inspection already failed closed.
     *
     * @param string $source      query, body, or cookies.
     * @param array  $data        Data to flatten
     * @param bool   $includeKeys Include keys
     *
     * @return array Flattened input
     */
    public function flattenInput(string $source, array $data, bool $includeKeys = true): array
    {
        $key = $source . ($includeKeys ? ':keys' : ':values');
        if (array_key_exists($key, $this->flattenedSources)) {
            return $this->flattenedSources[$key];
        }

        return $this->flattenedSources[$key] = $this->flattenValues($data, $includeKeys);
    }

    /**
     * Flatten input while enforcing inspection limits.
     *
     * @param array $data        Data to flatten
     * @param bool  $includeKeys Include keys
     *
     * @return array Flattened input
     */
    public function flattenValues(array $data, bool $includeKeys = true): array
    {
        $maxDepth = $this->limits->maxDepth;
        $maxItems = $this->limits->maxItems;
        $maxValueBytes = $this->limits->maxBytes;

        $result = [];
        $stack = [];
        $processed = 0;

        foreach ($data as $key => $value) {
            if (count($stack) >= $maxItems) {
                $this->markInspectionIncomplete('Maximum number of inspected items exceeded');
                break;
            }

            $stack[] = [$value, $key, 1];
        }

        $stack = array_reverse($stack);
        while ($stack !== []) {
            if ($processed >= $maxItems) {
                $this->markInspectionIncomplete(
                    'Maximum number of inspected items exceeded'
                );
                break;
            }

            [$value, $key, $depth] = array_pop($stack);
            $processed++;
            if ($includeKeys && is_string($key) && $key !== '' && !is_numeric($key)) {
                if (strlen($key) > $maxValueBytes) {
                    $this->markInspectionIncomplete('Maximum input value size exceeded');
                    break;
                }

                $result[] = $key;
            }

            if (is_array($value)) {
                if ($value !== [] && $depth >= $maxDepth) {
                    $this->markInspectionIncomplete('Maximum input nesting depth exceeded');
                    break;
                }

                $children = [];
                foreach ($value as $childKey => $childValue) {
                    $children[] = [$childValue, $childKey, $depth + 1];

                    if (count($stack) + count($children) + $processed > $maxItems) {
                        $this->markInspectionIncomplete('Maximum number of inspected items exceeded');
                        break 2;
                    }
                }

                for ($i = count($children) - 1; $i >= 0; $i--) {
                    $stack[] = $children[$i];
                }

                continue;
            }

            if (is_scalar($value) || $value === null) {
                $stringValue = $value === null ? '' : (string)$value;
                if (strlen($stringValue) > $maxValueBytes) {
                    $this->markInspectionIncomplete('Maximum input value size exceeded');
                    break;
                }

                $result[] = $stringValue;
                continue;
            }

            // Objects and resources are not scanned. Failing open would hide a payload.
            $this->markInspectionIncomplete('Unsupported input value skipped');
            break;
        }

        return $result;
    }

    /**
     * Set attribute.
     *
     * @param string $key   Attribute key
     * @param mixed  $value Attribute value
     *
     * @return void Set attribute
     */
    public function setAttribute(string $key, mixed $value): void
    {
        $this->attributes[$key] = $value;
    }

    /**
     * Get attribute.
     *
     * @param string     $key     Attribute key
     * @param mixed|null $default Default value
     *
     * @return mixed Attribute value
     */
    public function getAttribute(string $key, mixed $default = null): mixed
    {
        return $this->attributes[$key] ?? $default;
    }

    /**
     * Mark inspection incomplete.
     *
     * @param string $reason Inspection incomplete reason
     *
     * @return void Mark inspection incomplete
     */
    public function markInspectionIncomplete(string $reason): void
    {
        $this->inspectionIncompleteReason ??= $reason;
    }

    /**
     * Get inspection incomplete reason.
     *
     * @return string|null Inspection incomplete reason
     */
    public function getInspectionIncompleteReason(): ?string
    {
        return $this->inspectionIncompleteReason;
    }

    /**
     * Validate a standalone string inspection target.
     *
     * @param string $value Value to inspect
     *
     * @return string Inspected value
     */
    public function inspectString(string $value): string
    {
        if (strlen($value) > $this->limits->maxBytes) {
            $this->markInspectionIncomplete('Maximum input value size exceeded');
        }

        return $value;
    }

    /**
     * Resolve client IP address.
     *
     * @param array $server                Server variables
     * @param array $headers               HTTP headers
     * @param array $trustedProxies        Trusted proxies
     * @param bool  $trustForwardedHeaders Trust forwarded headers
     *
     * @return string Client IP address
     */
    private static function resolveIp(
        array $server,
        array $headers,
        array $trustedProxies,
        bool  $trustForwardedHeaders
    ): string
    {
        $remoteAddr = (string)($server['REMOTE_ADDR'] ?? '');

        // if not trusting forwarded headers or proxy not trusted => REMOTE_ADDR
        $proxyTrusted = ($remoteAddr !== '' && $trustedProxies !== [])
            ? Net::ipMatchesAny($remoteAddr, $trustedProxies)
            : false;

        if (!$trustForwardedHeaders || !$proxyTrusted) {
            return $remoteAddr !== '' ? $remoteAddr : '0.0.0.0';
        }

        // Only X-Forwarded-For is trusted, and only by walking from the right
        // past trusted proxies. CF-Connecting-IP and X-Real-IP are single
        // client-controlled values unless the proxy strips them, so they are
        // not used for blocklist, rate limit, or abuse decisions.
        $xff = $headers['x-forwarded-for'] ?? ($server['HTTP_X_FORWARDED_FOR'] ?? null);
        if (is_string($xff) && $xff !== '') {
            // Traverse from right to left: find the first IP that is not a trusted proxy
            $parts = array_reverse(array_map('trim', explode(',', $xff)));
            foreach ($parts as $part) {
                if ($part === '' || !Net::isValidIp($part)) {
                    continue;
                }
                if (!Net::ipMatchesAny($part, $trustedProxies)) {
                    return $part;
                }
            }
            // If all IPs match trusted proxies, return the leftmost valid IP
            $leftmost = trim(explode(',', $xff)[0]);
            if (Net::isValidIp($leftmost)) {
                return $leftmost;
            }
        }

        return $remoteAddr !== '' ? $remoteAddr : '0.0.0.0';
    }

    /**
     * Extract HTTP headers from $_SERVER.
     *
     * @param array $server Server variables
     *
     * @return array HTTP headers
     */
    private static function extractHeaders(array $server): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (!str_starts_with($key, 'HTTP_')) {
                continue;
            }

            $name = str_replace('_', '-', substr($key, 5));
            $normalizedKey = strtolower($name);

            // Handle duplicate headers by keeping the last value
            // Some servers may send multiple values for the same header
            if (isset($headers[$normalizedKey])) {
                // If header already exists, append with comma (RFC 7230)
                $headers[$normalizedKey] .= ', ' . (string)$value;
            } else {
                $headers[$normalizedKey] = (string)$value;
            }
        }

        return $headers;
    }
}