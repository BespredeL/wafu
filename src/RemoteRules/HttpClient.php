<?php

declare(strict_types=1);

namespace Bespredel\Wafu\RemoteRules;

use Bespredel\Wafu\Core\Net;

final class HttpClient
{
    private const DEFAULT_USER_AGENT = 'WAFU-HttpClient/1.0 (+https://github.com/BespredeL/wafu)';

    /**
     * Get HTTP response.
     *
     * @param string $url     URL
     * @param array  $headers Headers
     *
     * @return array HTTP response
     *
     * @throws \RuntimeException
     */
    public function get(string $url, array $headers = []): array
    {
        if (!Net::isSafeExternalUrl($url)) {
            return $this->emptyResponse();
        }

        // Without cURL we cannot safely pin DNS resolution to verified IPs.
        if (!function_exists('curl_init')) {
            return $this->emptyResponse();
        }

        $parsed = parse_url($url);

        if ($parsed === false || empty($parsed['host'])) {
            return $this->emptyResponse();
        }

        $host = strtolower(trim($parsed['host'], '[]'));
        $scheme = strtolower($parsed['scheme']);
        $port = (int)($parsed['port'] ?? ($scheme === 'https' ? 443 : 80));

        $addresses = Net::resolvePublicAddresses($host);

        if ($addresses === []) {
            return $this->emptyResponse();
        }

        return $this->curlGet($url, $headers, $host, $port, $addresses);
    }

    /**
     * Get HTTP response using cURL.
     *
     * @param string $url       URL to request
     * @param array  $headers   Headers to send
     * @param string $host      Host to resolve
     * @param int    $port      Port to resolve
     * @param array  $addresses Addresses to resolve
     *
     * @return array HTTP response
     *
     * @throws \RuntimeException
     */
    private function curlGet(string $url, array $headers, string $host, int $port, array $addresses): array
    {
        $ch = curl_init();

        if ($ch === false) {
            return $this->emptyResponse();
        }

        $resolve = [];

        foreach ($addresses as $address) {
            // cURL requires IPv6 addresses in square brackets.
            $curlAddress = str_contains($address, ':')
                ? '[' . $address . ']'
                : $address;

            $resolve[] = $host . ':' . $port . ':' . $curlAddress;
        }

        $headerLines = $this->buildHeaderLines($headers);

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_HEADER         => true,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT      => self::DEFAULT_USER_AGENT,
            CURLOPT_RESOLVE        => $resolve,

            // Do not allow environment proxy settings to bypass DNS pinning.
            CURLOPT_PROXY          => '',
            CURLOPT_NOPROXY        => '*',
        ];

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'http,https';
        }

        curl_setopt_array($ch, $options);

        $raw = curl_exec($ch);
        $errno = curl_errno($ch);
        $info = curl_getinfo($ch);

        curl_close($ch);

        if ($raw === false || $errno !== 0) {
            return $this->emptyResponse();
        }

        $headerSize = (int)($info['header_size'] ?? 0);

        return [
            'status'  => (int)($info['http_code'] ?? 0),
            'headers' => $this->parseHeaders(substr($raw, 0, $headerSize)),
            'body'    => substr($raw, $headerSize),
        ];
    }

    /**
     * Build and sanitize HTTP header lines.
     *
     * @param array $headers Headers to build
     *
     * @return array Sanitized HTTP header lines
     *
     * @throws \RuntimeException If the headers are not scalar
     */
    private function buildHeaderLines(array $headers): array
    {
        $headerLines = [];
        $hasUserAgent = false;

        foreach ($headers as $key => $value) {
            if (!is_scalar($key) || !is_scalar($value)) {
                continue;
            }

            $key = trim((string)$key);
            $value = trim((string)$value);

            // Reject CR/LF instead of silently modifying header values.
            if ($key === '' || preg_match('/[\r\n:]/', $key) || preg_match('/[\r\n]/', $value)) {
                continue;
            }

            if (strtolower($key) === 'user-agent') {
                $hasUserAgent = true;
            }

            $headerLines[] = $key . ': ' . $value;
        }

        if (!$hasUserAgent) {
            $headerLines[] = 'User-Agent: ' . self::DEFAULT_USER_AGENT;
        }

        return $headerLines;
    }

    /**
     * Parse HTTP headers.
     *
     * @param string $raw Raw HTTP headers
     *
     * @return array Parsed HTTP headers
     *
     * @throws \RuntimeException If the HTTP headers are not valid
     */
    private function parseHeaders(string $raw): array
    {
        $headers = [];
        $lines = preg_split('/\r\n|\n|\r/', $raw) ?: [];

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '' || !str_contains($line, ':')) {
                continue;
            }

            [$key, $value] = explode(':', $line, 2);

            $key = strtolower(trim($key));
            $value = trim($value);

            if ($key === '') {
                continue;
            }

            if (isset($headers[$key])) {
                $headers[$key] .= ', ' . $value;
            } else {
                $headers[$key] = $value;
            }
        }

        return $headers;
    }

    /**
     * Return a safe empty response.
     *
     * @return array Empty HTTP response
     */
    private function emptyResponse(): array
    {
        return [
            'status'  => 0,
            'headers' => [],
            'body'    => '',
        ];
    }
}