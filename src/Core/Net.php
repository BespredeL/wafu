<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Core;

final class Net
{
    /**
     * Check: IP is included in CIDR (IPv4/IPv6).
     *
     * @param string $ip   IP address
     * @param string $cidr CIDR
     *
     * @return bool IP is included in CIDR
     */
    public static function ipInCidr(string $ip, string $cidr): bool
    {
        if ($ip === '' || $cidr === '' || !str_contains($cidr, '/')) {
            return false;
        }

        [$subnet, $maskStr] = array_pad(explode('/', $cidr, 2), 2, '');

        if ($maskStr === '' || !preg_match('/^\d+$/D', $maskStr)) {
            return false;
        }

        $mask = (int)$maskStr;
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);

        if ($ipBin === false || $subBin === false) {
            return false;
        }

        $length = strlen($ipBin);

        if (strlen($subBin) !== $length) {
            return false;
        }

        $maxMask = $length * 8;
        if ($mask < 0 || $mask > $maxMask) {
            return false;
        }

        if ($mask === 0) {
            return true;
        }

        $bytes = intdiv($mask, 8);
        $bits = $mask % 8;

        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) {
            return false;
        }

        if ($bits > 0) {
            $ipByte = ord($ipBin[$bytes]);
            $subByte = ord($subBin[$bytes]);
            $maskByte = (0xFF << (8 - $bits)) & 0xFF;

            return ($ipByte & $maskByte) === ($subByte & $maskByte);
        }

        return true;
    }

    /**
     * Check IP against a list of rules: IP or CIDR.
     *
     * @param string $ip    IP address
     * @param array  $rules Rules
     *
     * @return bool IP matches any rule
     */
    public static function ipMatchesAny(string $ip, array $rules): bool
    {
        foreach ($rules as $rule) {
            if (!is_string($rule) || $rule === '') {
                continue;
            }

            if (str_contains($rule, '/')) {
                if (self::ipInCidr($ip, $rule)) {
                    return true;
                }
            } elseif ($ip === $rule) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate IP address format (IPv4 or IPv6).
     *
     * @param string $ip IP address
     *
     * @return bool IP is valid
     */
    public static function isValidIp(string $ip): bool
    {
        if ($ip === '') {
            return false;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6) !== false;
    }

    /**
     * Check if IP address is internal/private (localhost, private ranges, reserved).
     *
     * @param string $ip IP address
     *
     * @return bool IP is internal
     */
    public static function isInternalIp(string $ip): bool
    {
        if (!self::isValidIp($ip)) {
            return true;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    /**
     * Resolve a hostname and return only public IP addresses.
     *
     * The whole hostname is rejected if any DNS answer is private,
     * reserved or invalid.
     *
     * @param string $hostname Hostname to resolve.
     *
     * @return array Array of public IP addresses.
     */
    public static function resolvePublicAddresses(string $hostname): array
    {
        $hostname = strtolower(rtrim(trim($hostname), '.'));

        if ($hostname === '') {
            return [];
        }

        // IP literals do not require DNS resolution.
        if (self::isValidIp($hostname)) {
            return self::isInternalIp($hostname) ? [] : [$hostname];
        }

        if (strlen($hostname) > 253 || filter_var($hostname, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
            return [];
        }

        if (
            $hostname === 'localhost'
            || str_ends_with($hostname, '.localhost')
            || str_ends_with($hostname, '.local')
            || str_ends_with($hostname, '.internal')
            || str_ends_with($hostname, '.lan')
            || str_ends_with($hostname, '.corp')
            || str_ends_with($hostname, '.localdomain')
        ) {
            return [];
        }

        if (!function_exists('dns_get_record')) {
            return [];
        }

        $records = @dns_get_record($hostname, DNS_A | DNS_AAAA);

        if (!is_array($records) || $records === []) {
            return [];
        }

        $addresses = [];

        foreach ($records as $record) {
            $ip = null;

            if (($record['type'] ?? null) === 'A') {
                $ip = $record['ip'] ?? null;
            } elseif (($record['type'] ?? null) === 'AAAA') {
                $ip = $record['ipv6'] ?? null;
            }

            if (!is_string($ip) || !self::isValidIp($ip)) {
                return [];
            }

            // Reject the entire hostname if any answer is unsafe.
            if (self::isInternalIp($ip)) {
                return [];
            }

            $addresses[] = $ip;
        }

        return array_values(array_unique($addresses));
    }

    /**
     * Check if hostname resolves to internal IP address.
     *
     * @param string $hostname Hostname
     *
     * @return bool Hostname resolves to internal IP address
     */
    public static function isInternalHost(string $hostname): bool
    {
        return self::resolvePublicAddresses($hostname) === [];
    }

    /**
     * Validate URL and check if it's safe for external requests (not internal).
     *
     * @param string $url URL
     *
     * @return bool URL is safe for external requests
     */
    public static function isSafeExternalUrl(string $url): bool
    {
        if ($url === '' || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parsed = parse_url($url);

        if ($parsed === false) {
            return false;
        }

        $scheme = strtolower($parsed['scheme'] ?? '');

        if (!in_array($scheme, ['http', 'https'], true)) {
            return false;
        }

        // Credentials in URLs are not accepted.
        if (isset($parsed['user']) || isset($parsed['pass'])) {
            return false;
        }

        $host = $parsed['host'] ?? '';

        if ($host === '') {
            return false;
        }

        // Reject invalid ports.
        if (isset($parsed['port']) && ($parsed['port'] < 1 || $parsed['port'] > 65535)) {
            return false;
        }

        return self::resolvePublicAddresses($host) !== [];
    }
}