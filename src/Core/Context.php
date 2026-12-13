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
     * Cached payload
     *
     * @var array|null
     */
    private ?array $cachedPayload = null;

    /**
     * Constructor.
     *
     * @param array $server                $_SERVER or adapted array
     * @param array $query                 $_GET
     * @param array $body                  $_POST / parsed body
     * @param array $cookies               $_COOKIE
     * @param array $headers               HTTP headers
     * @param array $trustedProxies        CIDR/IP list of trusted proxies
     * @param bool  $trustForwardedHeaders whether to trust XFF/X-Real-IP (only if REMOTE_ADDR is in trustedProxies)
     * @param array $attributes            Initial context attributes
     */
    public function __construct(
        array $server,
        array $query = [],
        array $body = [],
        array $cookies = [],
        array $headers = [],
        array $trustedProxies = [],
        bool  $trustForwardedHeaders = false,
        array $attributes = []
    )
    {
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
     * @return string
     */
    public function getIp(): string
    {
        return $this->ip;
    }

    /**
     * Get HTTP method.
     *
     * @return string
     */
    public function getMethod(): string
    {
        return $this->method;
    }

    /**
     * Get requested URI.
     *
     * @return string
     */
    public function getUri(): string
    {
        return $this->uri;
    }

    /**
     * Get HTTP headers.
     *
     * @return array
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
     * @return string|null
     */
    public function getHeader(string $name): ?string
    {
        $key = strtolower($name);
        return $this->headers[$key] ?? null;
    }

    /**
     * Get query parameters.
     *
     * @return array
     */
    public function getQuery(): array
    {
        return $this->query;
    }

    /**
     * Get request body.
     *
     * @return array
     */
    public function getBody(): array
    {
        return $this->body;
    }

    /**
     * Get cookies.
     *
     * @return array
     */
    public function getCookies(): array
    {
        return $this->cookies;
    }

    /**
     * Get merged query, body and cookies.
     *
     * @return array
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
     * @return array
     */
    public function getFlattenedPayload(bool $includeKeys = false): array
    {
        if (!$includeKeys && $this->cachedFlattenedPayload !== null) {
            return $this->cachedFlattenedPayload;
        }

        $maxDepth = 32;
        $maxItems = 10000;
        $maxValueLength = 8192;

        $result = [];
        $processed = 0;
        $scheduled = 0;

        $sources = [
            $this->query,
            $this->body,
            $this->cookies,
        ];

        foreach ($sources as $source) {
            if ($scheduled >= $maxItems) {
                break;
            }

            $stack = [];
            $batch = [];

            foreach ($source as $key => $value) {
                if ($scheduled + count($batch) >= $maxItems) {
                    break;
                }

                $batch[] = [$value, $key, 1];
            }

            for ($i = count($batch) - 1; $i >= 0; $i--) {
                $stack[] = $batch[$i];
                $scheduled++;
            }

            while ($stack !== [] && $processed < $maxItems) {
                $item = array_pop($stack);

                if (!is_array($item) || count($item) !== 3) {
                    continue;
                }

                [$value, $key, $depth] = $item;
                $processed++;

                if ($includeKeys && is_string($key) && $key !== '' && !is_numeric($key)) {
                    $result[] = substr($key, 0, $maxValueLength);
                }

                if (is_array($value)) {
                    if ($depth >= $maxDepth) {
                        continue;
                    }

                    $children = [];
                    foreach ($value as $childKey => $childValue) {
                        if ($scheduled + count($children) >= $maxItems) {
                            break;
                        }

                        $children[] = [
                            $childValue,
                            $childKey,
                            $depth + 1,
                        ];
                    }

                    for ($i = count($children) - 1; $i >= 0; $i--) {
                        $stack[] = $children[$i];
                        $scheduled++;
                    }

                    continue;
                }

                if (is_scalar($value) || $value === null) {
                    $string = $value === null ? '' : (string)$value;
                    $result[] = substr($string, 0, $maxValueLength);
                }
            }

            if ($processed >= $maxItems) {
                break;
            }
        }

        if (!$includeKeys) {
            $this->cachedFlattenedPayload = $result;
        }

        return $result;
    }

    /**
     * Set attribute.
     *
     * @param string $key
     * @param mixed  $value
     *
     * @return void
     */
    public function setAttribute(string $key, mixed $value): void
    {
        $this->attributes[$key] = $value;
    }

    /**
     * Get attribute.
     *
     * @param string     $key
     * @param mixed|null $default
     *
     * @return mixed
     */
    public function getAttribute(string $key, mixed $default = null): mixed
    {
        return $this->attributes[$key] ?? $default;
    }

    /**
     * Resolve client IP address.
     *
     * @param array $server
     * @param array $headers
     * @param array $trustedProxies
     * @param bool  $trustForwardedHeaders
     *
     * @return string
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

        // Priority: CF / X-Real-IP / XFF (first)
        $cf = $headers['cf-connecting-ip'] ?? ($server['HTTP_CF_CONNECTING_IP'] ?? null);
        if (is_string($cf) && $cf !== '') {
            $ip = trim(explode(',', $cf)[0]);
            if (Net::isValidIp($ip)) {
                return $ip;
            }
        }

        $xri = $headers['x-real-ip'] ?? ($server['HTTP_X_REAL_IP'] ?? null);
        if (is_string($xri) && $xri !== '') {
            $ip = trim(explode(',', $xri)[0]);
            if (Net::isValidIp($ip)) {
                return $ip;
            }
        }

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
     * @param array $server
     *
     * @return array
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