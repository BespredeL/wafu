<?php

declare(strict_types=1);

namespace Bespredel\Wafu\RemoteRules;

use JsonException;
use RuntimeException;
use Throwable;

final class RulesManager
{
    /**
     * Rules manager constructor.
     *
     * @param HttpClient $httpClient HTTP client
     * @param FileCache  $cache      Cache
     * @param array      $settings   Settings
     */
    public function __construct(
        private HttpClient $httpClient,
        private FileCache  $cache,
        private array      $settings
    )
    {
    }

    /**
     * Fetch and verify remote ruleset.
     *
     * @return array|null Ruleset configuration
     *
     * @throws \RuntimeException
     */
    public function fetchConfig(): ?array
    {
        if (($this->settings['enabled'] ?? false) !== true) {
            return null;
        }

        $publicKey = $this->getPublicKey();

        $cached = $this->cache->read();
        $verifiedCache = $this->verifyCachedRuleset($cached, $publicKey);

        $now = time();

        $fetchedAt = (int)($cached['_fetched_at'] ?? 0);
        $ttl = (int)($cached['_ttl'] ?? 0);

        $maxTtl = max(0, (int)($this->settings['max_ttl'] ?? 0));

        if ($maxTtl > 0) {
            $ttl = min($ttl, $maxTtl);
        }

        if ($verifiedCache !== null && $fetchedAt > 0 && $fetchedAt <= $now && $this->isFresh($now, $fetchedAt, $ttl)) {
            return $verifiedCache['config'];
        }

        $endpoint = (string)($this->settings['endpoint'] ?? '');

        if ($endpoint === '') {
            return $this->fallback($verifiedCache);
        }

        $headers = (array)($this->settings['headers'] ?? []);
        $etag = (string)($cached['_etag'] ?? '');

        if ($etag !== '') {
            $headers['If-None-Match'] = $etag;
        }

        try {
            $response = $this->httpClient->get($endpoint, $headers);
        }
        catch (Throwable) {
            return $this->fallback($verifiedCache);
        }

        $status = (int)($response['status'] ?? 0);

        // The server confirms that the cached representation is unchanged.
        if ($status === 304 && $verifiedCache !== null) {
            $this->refreshCacheMetadata($cached, $verifiedCache, $now, $maxTtl);

            return $verifiedCache['config'];
        }

        if ($status < 200 || $status >= 300) {
            return $this->fallback($verifiedCache);
        }

        $body = (string)($response['body'] ?? '');

        $maxJsonSize = max(1, (int)($this->settings['max_json_size'] ?? 10485760));
        if (strlen($body) > $maxJsonSize) {
            return $this->fallback($verifiedCache);
        }

        try {
            $ruleset = json_decode($body, false, 32, JSON_THROW_ON_ERROR);

            if (!$ruleset instanceof \stdClass) {
                throw new RuntimeException('Ruleset must be a JSON object');
            }

            $this->validateRuleset($ruleset);
            $this->verifySignature($ruleset, $publicKey);

            $config = $this->toArray($ruleset->config);

            if (!is_array($config)) {
                throw new RuntimeException('Ruleset config must be an object');
            }

            $ttl = $ruleset->ttl ?? 300;

            if (!is_int($ttl) || $ttl < 0) {
                throw new RuntimeException('Invalid ruleset TTL');
            }

            if ($maxTtl > 0) {
                $ttl = min($ttl, $maxTtl);
            }
        }
        catch (Throwable) {
            return $this->fallback($verifiedCache);
        }

        $responseHeaders = (array)($response['headers'] ?? []);

        $newEtag = (string)($responseHeaders['etag'] ?? '');

        // Cache only a successfully verified ruleset.
        try {
            $this->cache->write([
                '_etag'         => $newEtag,
                '_fetched_at'   => $now,
                '_ttl'          => $ttl,
                '_ruleset_json' => $body,
            ]);
        }
        catch (Throwable) {
            // A cache write failure must not invalidate
            // an already verified response.
        }

        return $config;
    }

    /**
     * Load and validate the configured RSA public key.
     *
     * @return \OpenSSLAsymmetricKey RSA public key
     *
     * @throws \RuntimeException
     */
    private function getPublicKey(): \OpenSSLAsymmetricKey
    {
        $signature = (array)($this->settings['signature'] ?? []);

        if (($signature['enabled'] ?? false) !== true) {
            throw new RuntimeException('Remote rules require signature verification');
        }

        if (($signature['algo'] ?? 'rsa-sha256') !== 'rsa-sha256') {
            throw new RuntimeException('Only RSA-SHA256 signatures are supported');
        }

        if (!function_exists('openssl_verify')) {
            throw new RuntimeException('ext-openssl is required for remote rules');
        }

        $pem = trim((string)($signature['public_key'] ?? ''));

        if ($pem === '') {
            throw new RuntimeException('Remote rules public key is missing');
        }

        $key = openssl_pkey_get_public($pem);

        if ($key === false) {
            throw new RuntimeException('Invalid RSA public key');
        }

        $details = openssl_pkey_get_details($key);

        if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || (int)($details['bits'] ?? 0) < 2048) {
            throw new RuntimeException('RSA public key must be at least 2048 bits');
        }

        return $key;
    }

    /**
     * Verify cached raw JSON.
     *
     * @param array|null            $cached    Cached ruleset
     * @param \OpenSSLAsymmetricKey $publicKey RSA public key
     *
     * @return array|null Verified ruleset configuration
     *
     * @throws \RuntimeException
     */
    private function verifyCachedRuleset(?array $cached, \OpenSSLAsymmetricKey $publicKey): ?array
    {
        if (!is_array($cached) || !isset($cached['_ruleset_json']) || !is_string($cached['_ruleset_json'])) {
            return null;
        }

        $raw = $cached['_ruleset_json'];

        $maxJsonSize = max(1, (int)($this->settings['max_json_size'] ?? 10485760));
        if (strlen($raw) > $maxJsonSize) {
            return null;
        }

        try {
            $ruleset = json_decode($raw, false, 32, JSON_THROW_ON_ERROR);

            if (!$ruleset instanceof \stdClass) {
                return null;
            }

            $this->validateRuleset($ruleset);
            $this->verifySignature($ruleset, $publicKey);

            $config = $this->toArray($ruleset->config);

            if (!is_array($config)) {
                return null;
            }

            $ttl = $ruleset->ttl ?? 300;

            if (!is_int($ttl) || $ttl < 0) {
                return null;
            }

            return [
                'config' => $config,
                'ttl'    => $ttl,
                'raw'    => $raw,
            ];
        }
        catch (Throwable) {
            return null;
        }
    }

    /**
     * Validate the basic ruleset structure.
     *
     * @param \stdClass $ruleset Ruleset
     *
     * @return void Validate the basic ruleset structure
     *
     * @throws \RuntimeException
     */
    private function validateRuleset(\stdClass $ruleset): void
    {
        if (!isset($ruleset->version) || !is_string($ruleset->version) || $ruleset->version === '') {
            throw new RuntimeException('Ruleset version is missing');
        }

        if (!isset($ruleset->config) || !$ruleset->config instanceof \stdClass) {
            throw new RuntimeException('Ruleset config must be an object');
        }

        if (isset($ruleset->ttl) && (!is_int($ruleset->ttl) || $ruleset->ttl < 0)) {
            throw new RuntimeException('Invalid ruleset TTL');
        }
    }

    /**
     * Verify RSA-SHA256 detached signature.
     *
     * @param \stdClass             $ruleset   Ruleset
     * @param \OpenSSLAsymmetricKey $publicKey RSA public key
     *
     * @return void Verify RSA-SHA256 detached signature
     *
     * @throws \RuntimeException
     */
    private function verifySignature(\stdClass $ruleset, \OpenSSLAsymmetricKey $publicKey): void
    {
        $signatureConfig = (array)($this->settings['signature'] ?? []);
        $field = (string)($signatureConfig['field'] ?? 'signature');
        $encodedSignature = $ruleset->{$field} ?? null;

        if (!is_string($encodedSignature) || $encodedSignature === '') {
            throw new RuntimeException('Ruleset signature is missing');
        }

        $signature = base64_decode($encodedSignature, true);
        if ($signature === false) {
            throw new RuntimeException('Invalid Base64 signature');
        }

        $payload = clone $ruleset;
        unset($payload->{$field});

        $this->sortObjectsRecursively($payload);

        try {
            $message = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        }
        catch (JsonException $exception) {
            throw new RuntimeException('Failed to serialize ruleset for signature verification', 0, $exception);
        }

        $result = openssl_verify($message, $signature, $publicKey, OPENSSL_ALGO_SHA256);
        if ($result !== 1) {
            throw new RuntimeException('Ruleset signature verification failed');
        }
    }

    /**
     * Recursively sort JSON object properties.
     *
     * @param mixed $value Value to sort
     *
     * @return void Sort objects recursively
     *
     * @throws \RuntimeException If the value is not an object
     */
    private function sortObjectsRecursively(mixed $value): void
    {
        if ($value instanceof \stdClass) {
            $properties = get_object_vars($value);
            ksort($properties);

            foreach ($properties as $key => $child) {
                $this->sortObjectsRecursively($child);
            }

            foreach (array_keys(get_object_vars($value)) as $key) {
                unset($value->{$key});
            }

            foreach ($properties as $key => $child) {
                $value->{$key} = $child;
            }

            return;
        }

        if (is_array($value)) {
            foreach ($value as $child) {
                $this->sortObjectsRecursively($child);
            }
        }
    }

    /**
     * Convert decoded JSON objects into PHP arrays.
     *
     * @param mixed $value Value to convert
     *
     * @return mixed Converted value
     *
     * @throws \RuntimeException If the value is not an object or array
     */
    private function toArray(mixed $value): mixed
    {
        if ($value instanceof \stdClass) {
            $result = [];

            foreach (get_object_vars($value) as $key => $item) {
                $result[$key] = $this->toArray($item);
            }

            return $result;
        }

        if (is_array($value)) {
            return array_map(fn(mixed $item): mixed => $this->toArray($item), $value);
        }

        return $value;
    }

    /**
     * Refresh metadata after a valid HTTP 304 response.
     *
     * @param array $cached        Cached ruleset
     * @param array $verifiedCache Verified ruleset
     * @param int   $now           Current timestamp
     * @param int   $maxTtl        Maximum TTL
     *
     * @return void Refresh cache metadata
     *
     * @throws \RuntimeException
     */
    private function refreshCacheMetadata(array $cached, array $verifiedCache, int $now, int $maxTtl): void
    {
        $ttl = $verifiedCache['ttl'];

        if ($maxTtl > 0) {
            $ttl = min($ttl, $maxTtl);
        }

        try {
            $this->cache->write([
                '_etag'         => (string)($cached['_etag'] ?? ''),
                '_fetched_at'   => $now,
                '_ttl'          => $ttl,
                '_ruleset_json' => $verifiedCache['raw'],
            ]);
        }
        catch (Throwable) {
            // The verified cached ruleset remains usable.
        }
    }

    /**
     * Check cache freshness.
     *
     * @param int $now       Current timestamp
     * @param int $fetchedAt Fetched at timestamp
     * @param int $ttl       Time to live
     *
     * @return bool Cache is fresh
     */
    private function isFresh(int $now, int $fetchedAt, int $ttl): bool
    {
        return $ttl > 0 && ($now - $fetchedAt) < $ttl;
    }

    /**
     * Use verified cache only when configured to do so.
     *
     * @param array|null $verifiedCache Verified ruleset
     *
     * @return array|null Verified ruleset configuration
     */
    private function fallback(?array $verifiedCache): ?array
    {
        if (($this->settings['use_cache_on_error'] ?? true) !== true) {
            return null;
        }

        return $verifiedCache['config'] ?? null;
    }
}