<?php

declare(strict_types=1);

namespace Bespredel\Wafu\Modules;

use Bespredel\Wafu\Contracts\ActionInterface;

final class RegexMatchModule extends AbstractPatternModule
{
    /**
     * Regex match module constructor.
     *
     * @param array                $targets  Targets (query, body)
     * @param array                $patterns Patterns (regular expressions)
     * @param ActionInterface|null $onMatch  On match action (allow, block, challenge)
     * @param string               $reason   Reason (regex pattern matched)
     */
    public function __construct(
        array            $targets = ['query', 'body'],
        array            $patterns = [],
        ?ActionInterface $onMatch = null,
        string           $reason = 'Attack pattern matched'
    )
    {
        parent::__construct($targets, $patterns, $onMatch, $reason);
    }
}