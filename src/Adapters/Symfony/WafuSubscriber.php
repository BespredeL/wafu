<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Adapters\Symfony;

use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Http\RequestBody;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final class WafuSubscriber implements EventSubscriberInterface
{
    /**
     * WafuSubscriber constructor.
     *
     * @param Kernel          $wafKernel Kernel instance
     * @param LoggerInterface $logger    Logger instance
     */
    public function __construct(
        private Kernel          $wafKernel,
        private LoggerInterface $logger
    )
    {
    }

    /**
     * Get subscribed events.
     *
     * @return array[] Subscribed events
     */
    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST  => ['onKernelRequest', 100],
            KernelEvents::RESPONSE => ['onKernelResponse', -100],
        ];
    }

    /**
     * Handle kernel request.
     *
     * @param RequestEvent $event Request event
     *
     * @return void Handle kernel request
     *
     * @throws \ReflectionException
     */
    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();

        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            $headers[strtolower($name)] = is_array($values)
                ? implode(', ', $values)
                : (string)$values;
        }

        $contentType = $request->headers->get('Content-Type');
        $body = RequestBody::build(
            $request->request->all(),
            RequestBody::shouldReadRaw($contentType) ? $request->getContent() : '',
            $contentType,
            RequestBody::collectFileNames($request->files->all()),
            $this->wafKernel->getInspectionLimits()->maxDepth
        );

        $result = $this->wafKernel->handleWithContext(
            $request->server->all(),
            $request->query->all(),
            $body,
            $request->cookies->all(),
            $headers,
            [ContextKeys::LOGGER => $this->logger]
        );

        $context = $result['context'];
        $decision = $result['decision'];

        $request->attributes->set('_wafu_context', $context);

        if ($decision->isBlocked()) {
            $event->setResponse($this->createBlockedResponse($context, $decision));
        }
    }

    /**
     * Handle kernel response (e.g. for NotFoundAbuse module).
     *
     * @param ResponseEvent $event Response event
     *
     * @return void Handle kernel response
     *
     * @throws \ReflectionException
     */
    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $response = $event->getResponse();
        if ($response->getStatusCode() !== Response::HTTP_NOT_FOUND) {
            return;
        }

        $request = $event->getRequest();
        $context = $request->attributes->get('_wafu_context');
        if (!$context instanceof Context) {
            return;
        }

        $decision = $this->wafKernel->handleResponse($context, Response::HTTP_NOT_FOUND);
        if ($decision->isBlocked()) {
            $event->setResponse($this->createBlockedResponse($context, $decision));
        }
    }

    /**
     * Build an HTTP response from a WAFU decision.
     *
     * @param Context  $context  WAFU context.
     * @param Decision $decision WAFU decision.
     *
     * @return Response Blocked response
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

        $headers = array_replace(
            (array)($respSpec['headers'] ?? []),
            $decision->getHeaders()
        );

        $hasContentType = false;
        foreach ($headers as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }

            if (strtolower((string)$name) === 'content-type') {
                $hasContentType = true;
            }
        }

        if (!$hasContentType) {
            $headers['Content-Type'] = 'text/plain; charset=utf-8';
        }

        return new Response($body, $status, $headers);
    }
}
