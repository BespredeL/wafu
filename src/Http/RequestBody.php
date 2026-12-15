<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Http;

use Bespredel\Wafu\Core\InspectionLimits;

/**
 * Builds the body array inspected by the WAF.
 *
 * Form fields alone miss JSON, raw payloads, and upload filenames.
 */
final class RequestBody
{
    /**
     * Form and multipart bodies are already parsed. Their raw bytes are not inspected.
     *
     * @param string|null $contentType Content-Type header
     *
     * @return bool Should read raw
     */
    public static function shouldReadRaw(?string $contentType): bool
    {
        return !self::isForm(self::mediaType($contentType));
    }

    /**
     * Merge form fields with a raw body and upload filenames.
     *
     * JSON objects and lists are decoded (depth 32) and merged in.
     * Other non-form bodies are kept under `_raw`. Upload client filenames
     * are kept under `_files` so path and extension checks can see them.
     *
     * @param array       $fields      Parsed form fields.
     * @param string      $raw         Raw request body.
     * @param string|null $contentType Content-Type header.
     * @param string[]    $fileNames   Client-supplied upload filenames.
     * @param int         $maxDepth    JSON decode depth. Matches inspection.max_depth.
     *
     * @return array Body array
     */
    public static function build(
        array   $fields,
        string  $raw = '',
        ?string $contentType = null,
        array   $fileNames = [],
        int     $maxDepth = InspectionLimits::DEFAULT_MAX_DEPTH
    ): array
    {
        $media = self::mediaType($contentType);
        $depth = max(1, $maxDepth);

        if ($raw !== '') {
            if (self::isJson($media)) {
                $decoded = json_decode($raw, true, $depth);
                if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
                    $fields = array_replace($fields, $decoded);
                } else {
                    $fields['_raw'] = $raw;
                }
            } elseif (!self::isForm($media) && !($media === '' && $fields !== [])) {
                $fields['_raw'] = $raw;
            }
        }

        $names = [];
        foreach ($fileNames as $name) {
            if (is_string($name) && $name !== '') {
                $names[] = $name;
            }
        }

        if ($names !== []) {
            $fields['_files'] = $names;
        }

        return $fields;
    }

    /**
     * Collect client filenames from a Symfony/Laravel file bag or $_FILES.
     *
     * @param array $files Files
     *
     * @return string[] Client-supplied upload filenames
     */
    public static function collectFileNames(array $files): array
    {
        $names = [];
        self::collectNames($files, $names);

        return $names;
    }

    /**
     * Collect names from a file.
     *
     * @param mixed    $file  File or array of files
     * @param string[] $names Client-supplied upload filenames
     */
    private static function collectNames(mixed $file, array &$names): void
    {
        if (is_array($file)) {
            if (array_key_exists('name', $file)) {
                self::collectNameValue($file['name'], $names);

                return;
            }

            foreach ($file as $item) {
                self::collectNames($item, $names);
            }

            return;
        }

        if (is_object($file) && method_exists($file, 'getClientOriginalName')) {
            $name = $file->getClientOriginalName();
            if (is_string($name) && $name !== '') {
                $names[] = $name;
            }
        }
    }

    /**
     * Collect name value.
     *
     * @param mixed    $value Value (string or array)
     * @param string[] $names Client-supplied upload filenames
     */
    private static function collectNameValue(mixed $value, array &$names): void
    {
        if (is_string($value)) {
            if ($value !== '') {
                $names[] = $value;
            }

            return;
        }

        if (is_array($value)) {
            foreach ($value as $item) {
                self::collectNameValue($item, $names);
            }
        }
    }

    /**
     * Get media type from content type.
     *
     * @param string|null $contentType Content type
     *
     * @return string Media type
     */
    private static function mediaType(?string $contentType): string
    {
        if ($contentType === null || $contentType === '') {
            return '';
        }

        return strtolower(trim(explode(';', $contentType, 2)[0]));
    }

    /**
     * Check if media type is JSON.
     *
     * @param string $media Media type
     *
     * @return bool Media type is JSON
     */
    private static function isJson(string $media): bool
    {
        return $media === 'application/json' || str_ends_with($media, '+json');
    }

    /**
     * Check if media type is form.
     *
     * @param string $media Media type
     *
     * @return bool Media type is form
     */
    private static function isForm(string $media): bool
    {
        return $media === 'application/x-www-form-urlencoded' || $media === 'multipart/form-data';
    }
}