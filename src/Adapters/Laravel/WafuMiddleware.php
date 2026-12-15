<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Adapters\Laravel;

use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Http\RequestBody;
use Closure;
use Illuminate\Http\Request;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Response;

/**
 * Laravel middleware for WAFU.
 *
 * Usage - apply all configured modules:
 *   Route::middleware('wafu')->group(function () { ... });
 *
 * Usage - apply only specific modules by their snake_case alias:
 *   Route::middleware('wafu:ip_blocklist,rate_limit')->group(function () { ... });
 *   Route::middleware('wafu:sql_injection,xss,lfi')->prefix('/admin')->group(function () { ... });
 *
 * The alias is derived from the module class basename converted to snake_case,
 * e.g. IpBlocklistModule => ip_blocklist_module  (or simply "ip_blocklist").
 * Both the full snake_case name and any prefix up to "_module" are accepted.
 */
final class WafuMiddleware
{
    /**
     * Fluent helper for defining route middleware with specific modules.
     *
     * Example:
     *   Route::middleware([WafuMiddleware::only('ip_blocklist', 'rate_limit')])
     *
     * @param string ...$modules List of module aliases to run.
     *
     * @return string Middleware string
     */
    public static function only(string ...$modules): string
    {
        if ($modules === []) {
            return static::class;
        }

        return static::class . ':' . implode(',', $modules);
    }

    /**
     * WafuMiddleware constructor.
     *
     * @param Kernel          $kernel Kernel instance
     * @param LoggerInterface $logger Logger instance
     */
    public function __construct(
        private Kernel          $kernel,
        private LoggerInterface $logger
    )
    {
    }

    /**
     * Handle the incoming request.
     *
     * @param Request $request    Request instance
     * @param Closure $next       Next closure
     * @param string  ...$modules Optional list of module aliases to run (empty = all configured modules).
     *
     * @return Response
     *
     * @throws \ReflectionException
     */
    public function handle(Request $request, Closure $next, string ...$modules): Response
    {
        $headers = [];

        foreach ($request->headers->all() as $name => $values) {
            $headers[strtolower($name)] = is_array($values)
                ? implode(', ', $values)
                : (string)$values;
        }

        $only = $this->normalizeModules($modules);

        $contentType = $request->headers->get('Content-Type');
        $body = RequestBody::build(
            $request->request->all(),
            RequestBody::shouldReadRaw($contentType) ? $request->getContent() : '',
            $contentType,
            RequestBody::collectFileNames($request->files->all()),
            $this->kernel->getInspectionLimits()->maxDepth
        );

        $result = $this->kernel->handleWithContext(
            $request->server->all(),
            $request->query->all(),
            $body,
            $request->cookies->all(),
            $headers,
            [ContextKeys::LOGGER => $this->logger],
            $only
        );

        $context = $result['context'];
        $decision = $result['decision'];

        if ($decision->isBlocked()) {
            return $this->createBlockedResponse($context, $decision);
        }

        $response = $next($request);

        if ($response->getStatusCode() === Response::HTTP_NOT_FOUND) {
            $responseDecision = $this->kernel->handleResponse($context, Response::HTTP_NOT_FOUND, $only);

            if ($responseDecision->isBlocked()) {
                return $this->createBlockedResponse($context, $responseDecision);
            }
        }

        return $response;
    }

    /**
     * Build an HTTP response from a WAFU decision.
     *
     * @param Context  $context  WAFU context.
     * @param Decision $decision WAFU decision.
     *
     * @return Response
     */
    private function createBlockedResponse(Context $context, Decision $decision): Response
    {
        $respSpec = $context->getAttribute(ContextKeys::RESPONSE, []);

        if (!is_array($respSpec)) {
            $respSpec = [];
        }

        $status = $decision->getStatus() > 0
            ? $decision->getStatus()
            : (int)($respSpec['status'] ?? Response::HTTP_FORBIDDEN);

        $body = $decision->getBody()
            ?? (is_string($respSpec['body'] ?? null) ? $respSpec['body'] : null)
            ?? ($decision->getReason() ?: 'Blocked by WAFU');

        $response = response($body, $status);

        $headers = array_replace((array)($respSpec['headers'] ?? []), $decision->getHeaders());
        foreach ($headers as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }

            $response->header((string)$name, (string)$value);
        }

        if (!$response->headers->has('Content-Type')) {
            $response->header('Content-Type', 'text/plain; charset=utf-8');
        }

        return $response;
    }

    /**
     * Normalize raw middleware parameter strings into a flat array of module aliases.
     *
     * @param string[] $modules Modules array
     *
     * @return string[] Normalized modules array
     */
    private function normalizeModules(array $modules): array
    {
        if ($modules === []) {
            return [];
        }

        $result = [];
        foreach ($modules as $param) {
            foreach (explode(',', $param) as $alias) {
                $alias = trim($alias);
                if ($alias !== '') {
                    $result[] = $alias;
                }
            }
        }

        return $result;
    }
}