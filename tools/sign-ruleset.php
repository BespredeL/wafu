<?php

declare(strict_types=1);

if ($argc < 2) {
    fwrite(STDERR, "Usage: php tools/sign-ruleset.php ruleset.json\n");
    exit(1);
}

$rulesetPath = $argv[1];
$privateKeyPem = getenv('WAFU_PRIVATE_KEY');

if (!is_string($privateKeyPem) || trim($privateKeyPem) === '') {
    fwrite(STDERR, "WAFU_PRIVATE_KEY is not configured.\n");
    exit(1);
}

if (!is_file($rulesetPath) || !is_readable($rulesetPath)) {
    fwrite(STDERR, "Ruleset file not found or unreadable.\n");
    exit(1);
}

if (!function_exists('openssl_sign')) {
    fwrite(STDERR, "PHP OpenSSL extension is required.\n");
    exit(1);
}

try {
    $json = file_get_contents($rulesetPath);

    if ($json === false) {
        throw new RuntimeException('Cannot read ruleset.');
    }

    $ruleset = json_decode($json, false, 32, JSON_THROW_ON_ERROR);

    if (!$ruleset instanceof stdClass) {
        throw new RuntimeException('Ruleset must be a JSON object.');
    }

    if (!isset($ruleset->version) || !is_string($ruleset->version) || $ruleset->version === '') {
        throw new RuntimeException('Ruleset version is missing.');
    }

    if (!isset($ruleset->config) || !$ruleset->config instanceof stdClass) {
        throw new RuntimeException('Ruleset config must be an object.');
    }

    $privateKey = openssl_pkey_get_private($privateKeyPem);

    if ($privateKey === false) {
        throw new RuntimeException('Invalid private key.');
    }

    $details = openssl_pkey_get_details($privateKey);

    if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || (int)($details['bits'] ?? 0) < 2048) {
        throw new RuntimeException('RSA key must be at least 2048 bits.');
    }

    // Remove an old signature before signing.
    unset($ruleset->signature);

    // Sort JSON objects recursively, preserving array order.
    $canonical = canonicalize($ruleset);

    $payload = json_encode($canonical, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

    $signature = '';

    if (!openssl_sign($payload, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Failed to sign ruleset.');
    }

    $ruleset->signature = base64_encode($signature);
    $output = json_encode($ruleset, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    $temporaryPath = $rulesetPath . '.tmp';

    if (file_put_contents($temporaryPath, $output, LOCK_EX) !== strlen($output)) {
        @unlink($temporaryPath);
        throw new RuntimeException('Failed to write signed ruleset.');
    }

    if (!rename($temporaryPath, $rulesetPath)) {
        @unlink($temporaryPath);
        throw new RuntimeException('Failed to replace ruleset.');
    }

    openssl_pkey_free($privateKey);

    fwrite(STDOUT, "Ruleset successfully signed.\n");
}
catch (Throwable $exception) {
    fwrite(STDERR, $exception->getMessage() . "\n");
    exit(1);
}

/**
 * Canonicalize JSON objects recursively.
 * JSON arrays retain their original order.
 */
function canonicalize(mixed $value): mixed
{
    if ($value instanceof stdClass) {
        $properties = get_object_vars($value);
        ksort($properties);

        $result = new stdClass();

        foreach ($properties as $key => $item) {
            $result->{$key} = canonicalize($item);
        }

        return $result;
    }

    if (is_array($value)) {
        return array_map('canonicalize', $value);
    }

    return $value;
}