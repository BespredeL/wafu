<?php

declare(strict_types=1);

use Bespredel\Wafu\Actions\BlockAction;
use Bespredel\Wafu\Actions\ChallengeAction;
use Bespredel\Wafu\Actions\LogAction;
use Bespredel\Wafu\Modules\HeaderModule;
use Bespredel\Wafu\Modules\IpBlocklistModule;
use Bespredel\Wafu\Modules\LfiModule;
use Bespredel\Wafu\Modules\MethodAllowlistModule;
use Bespredel\Wafu\Modules\NotFoundAbuseModule;
use Bespredel\Wafu\Modules\PathTraversalModule;
use Bespredel\Wafu\Modules\RateLimitModule;
use Bespredel\Wafu\Modules\RceModule;
use Bespredel\Wafu\Modules\RegexMatchModule;
use Bespredel\Wafu\Modules\UriAllowDenyModule;

return [

    /* ---------------------------------------------------------------------
     | Master switch
     | ---------------------------------------------------------------------
     */
    'enabled'                 => true,

    /* ---------------------------------------------------------------------
     | Mode
     | ---------------------------------------------------------------------
     |
     | enforce - block
     | report - log only (recommended for initial testing)
     */
    'mode'                    => 'enforce',

    /*
    |--------------------------------------------------------------------------
    | Trusted proxies & forwarded headers
    |--------------------------------------------------------------------------
    |
    | If the application is behind a trusted proxy/balancer (Nginx, Cloudflare, etc.),
    | specify the proxy's CIDR/IP and enable trust_forwarded_headers=true.
    | The proxy must append the client address to X-Forwarded-For and should
    | strip inbound CF-Connecting-IP / X-Real-IP. WAFU ignores those headers:
    | a client can spoof them when the proxy does not overwrite them.
    |
    | Otherwise, leave trust_forwarded_headers=false to prevent XFF spoofing.
    */
    'trusted_proxies'         => [
        // '127.0.0.1',
        // '10.0.0.0/8',
        // '172.16.0.0/12',
        // '192.168.0.0/16',
        // '203.0.113.10', // an example of a public IP proxy
    ],
    'trust_forwarded_headers' => false,

    /*
    |--------------------------------------------------------------------------
    | Inspection limits
    |--------------------------------------------------------------------------
    |
    | These bounds stay local. A remote ruleset cannot change them.
    |
    | max_bytes         — one string. Longer input is not truncated: the request is blocked.
    | max_items         — keys and values walked in one array.
    | max_depth         — array nesting, and JSON decode depth.
    | pcre_match_limit  — (*LIMIT_MATCH) baked into every pattern.
    | pcre_depth_limit  — (*LIMIT_DEPTH) baked into every pattern.
    |
    | A PCRE limit error blocks the request.
    */
    'inspection'              => [
        'max_bytes'        => 1048576,
        'max_items'        => 10000,
        'max_depth'        => 32,
        'pcre_match_limit' => 100000,
        'pcre_depth_limit' => 1000,
    ],

    /*
    |--------------------------------------------------------------------------
    | Access log
    |--------------------------------------------------------------------------
    |
    | Nothing is written until a protection module matches.
    | That client is then recorded, including later requests that pass the filters.
    |
    | enabled          — false until you want the journal. Stays local.
    | writer           — null appends JSON lines to a file. Set a class that
    |                    implements AuditWriter to store the same redacted
    |                    record somewhere else (a database, a logger, a queue).
    |                    The class is constructed without arguments.
    | track_seconds    — how long to keep recording the client after a match.
    | path             — file used when writer is null. null uses a private temp file.
    | max_file_bytes   — stop appending after this size (rotate the file yourself).
    | max_value_bytes  — truncate each stored string. Secrets are redacted first.
    */
    'access_log'              => [
        'enabled'         => false,
        'writer'          => null,
        'track_seconds'   => 3600,
        'path'            => null,
        'max_file_bytes'  => 10485760,
        'max_value_bytes' => 2048,
    ],

    /* ---------------------------------------------------------------------
     | Pipeline (execution order)
     | ---------------------------------------------------------------------
     |
     | Recommended: light checks first, regex checks later.
     */
    'pipeline'                => [
        // Fast checks first
        'ip_blocklist',
        'method_allowlist',
        'uri_rules',

        // Pattern matching
        'path_traversal',
        'lfi',
        'rce',

        // Regex pattern matching
        'sql_injection',
        'xss',

        // Resource-intensive checks last
        'bad_bots',
        'rate_limit',
        'not_found_abuse',
    ],

    /* ---------------------------------------------------------------------
     | Actions
     | ---------------------------------------------------------------------
     |
     | terminate:
     |  - true  (standalone PHP): the action itself terminates execution (echo+exit)
     |  - false (Laravel/Symfony): the action does NOT exit, and the adapter will return a Response
     */
    'actions'                 => [
        // Block action (blocks the request)
        'block'     => [
            'class'     => BlockAction::class,
            'status'    => 403,
            'message'   => 'Blocked by WAFU',
            'terminate' => false,
        ],

        // Challenge action (challenges the request)
        'challenge' => [
            'class'       => ChallengeAction::class,
            'status'      => 429,
            'message'     => 'Too many requests. Please retry later.',
            'retry_after' => 15,
            'terminate'   => false,
        ],

        // Log action (logs the request)
        'log'       => [
            'class'   => LogAction::class,
            'channel' => 'security',
            'level'   => 'warning',
        ],
    ],

    /* ---------------------------------------------------------------------
     | Pattern sets
     | ---------------------------------------------------------------------
     |
     | Pattern sets are reused in modules via patterns => ['set_name', ...]
     */
    'patterns'                => [
        /*
         * SQL injection
         */
        'sql_keywords'   => [
            '/\bUNION\s+(?:ALL\s+)?SELECT\b/i',
            '/\bUNION\b(?:[\s\/]+|\/\*[\s\S]*?\*\/)+SELECT\b/i',
            '/\bSELECT\s+(?:(?:\*|\d+|[\w\.\`\"]+\s*\([^\)]*\)|[\w\.\`\"]+)\s*,\s*)*(?:\*|\d+|[\w\.\`\"]+\s*\([^\)]*\))\s+FROM\b/i',
            '/\bSELECT\s+.*?\bFROM\s+[\w\.\`\"]+\s+(?:WHERE|JOIN|GROUP\s+BY|ORDER\s+BY|LIMIT|HAVING|--[ \t]|\/\*)/i',
            '/\bINSERT\s+INTO\b/i',
            '/\bUPDATE\b[\s\S]+\bSET\b/i',
            '/\bDELETE\s+FROM\b/i',
            '/\bDROP\s+(?:TABLE|DATABASE|VIEW|INDEX)\b/i',
            '/\bSLEEP\s*\(/i',
            '/\bBENCHMARK\s*\(/i',
            '/\bINFORMATION_SCHEMA\b/i',
            '/(?:--[ \t]|\/\*|(?:^|[^A-Za-z0-9])#(?:$|[^A-Za-z0-9]))/',
            '/\bOR\b\s+[\'"]?\w+[\'"]?\s*=\s*[\'"]?\w+[\'"]?/i',
        ],

        /*
         * XSS (Cross-Site Scripting)
         */
        'xss_basic'      => [
            '/<\s*script\b/i',
            '/<\s*\/\s*script\b/i',
            '/(?:javascript|vbscript)\s*:/i',
            '/<\s*[a-z][^>]{0,2000}\bon[a-z]+\s*=/i',
            '/\bsrcdoc\s*=/i',
            '/data\s*:\s*text\/html/i',
            '/document\.cookie/i',
        ],

        /*
         * Bad bots (bad bots and scanners)
         */
        'bad_bots_ua'    => [
            '/\bcurl\b/i',
            '/\bwget\b/i',
            '/python-requests/i',
            '/\bnikto\b/i',
            '/\bsqlmap\b/i',
            '/\bmasscan\b/i',
            '/\bnmap\b/i',
        ],

        /*
         * Path traversal (path traversal vulnerabilities)
         */
        'path_traversal' => [
            // ../ or ..\
            '/\.\.(\/|\\\\)/',

            // encoded
            '/%2e%2e(\/|%2f|\\\\|%5c)/i',

            // double encoded ../
            '/%252e%252e%252f/i',

            // overlong UTF-8 dot variants
            '/%c0%ae%c0%ae/i',
        ],

        /*
         * LFI (Local File Inclusion)
         */
        'lfi_files'      => [
            // PHP files
            '/\bphp:\/\/(?:filter|input|stdin|memory|temp|fd)\b/i',
            '/\b(?:expect|data|zip|phar):\/\//i',

            // Passwords files
            '/\/etc\/passwd\b/i',
            '/\/etc\/shadow\b/i',
            '/\/proc\/self\/environ\b/i',
            '/\/proc\/(?:self|[0-9]+)\/cmdline\b/i',

            // SSH keys files
            '/\b(?:\.ssh\/authorized_keys|\.ssh\/id_rsa|\.ssh\/id_ed25519)\b/i',
            '/\b(?:wp-config\.php|config\.php|configuration\.php|\.env)\b/i',

            // Logs files
            '/\b(?:access\.log|error\.log|nginx\.log|apache2\/.*log)\b/i',
        ],

        /*
         * RCE (Remote Code Execution)
         */
        'rce_signatures' => [
            // Command separators followed by command binaries or execution wrappers
            '/(?:;|\|\||&&|\||\n)\s*(?:bash|sh|cmd|powershell|pwsh|curl|wget|nc|netcat|ncat|socat|cat|id|whoami|uname)\b/i',
            '/`[^`\n]{1,200}`/',
            '/\$\(\s*(?:bash|sh|curl|wget|nc|netcat|ncat|id|whoami|uname|cat|python|perl|php)\b/i',
            '/%60[^%\s]{1,200}%60/',
            '/\b(?:bash|sh|cmd|powershell|pwsh)\s+-[cC]\b/',
            '/\b(?:python|perl|php|ruby)\s+-[cer]\b/i',
            '/\/bin\/(?:ba)?sh\b/',
        ],

        /*
         * URI deny rules (deny rules for URIs)
         */
        'uri_deny'       => [
            '/\.env(\.|$)/i',
            '/^\/\.git/',
            '/^\/vendor\b/',
            '/\.(sql|bak|old|backup|swp)$/i',
        ],
    ],

    /* ---------------------------------------------------------------------
     | Modules
     | ---------------------------------------------------------------------
     |
     | Patterns supports:
     | - Set names: 'sql_keywords'
     | - Direct regex: '/.../i'
     |
     | The modular registry will expand everything into a final regex list.
     */
    'modules'                 => [
        /*
         * IP/CIDR blocklist (IPv4/IPv6).
         */
        'ip_blocklist'     => [
            'class'     => IpBlocklistModule::class,
            'blocklist' => [
                // '1.2.3.4',
                // '10.0.0.0/8',
                // '2001:db8::/32',
            ],
            'on_match'  => 'block',
            'reason'    => 'IP blocked',
        ],

        /*
         * Allowlist HTTP methods.
         */
        'method_allowlist' => [
            'class'   => MethodAllowlistModule::class,
            'allow'   => ['GET', 'POST', 'HEAD'],
            'on_deny' => 'block',
            'reason'  => 'HTTP method not allowed',
        ],

        /*
         * URI allow/deny rules.
         *
         * If allow_* is set, everything that is not matched will be prohibited.
         */
        'uri_rules'        => [

            // Class to use for the module.
            'class'        => UriAllowDenyModule::class,

            //Allowlist (optional). If not needed, leave blank.
            'allow_prefix' => [
                '/', // Allow all (example). For strict mode, remove and specify dotted paths.
                // '/api',
                // '/login',
            ],

            // Allow regex (optional). If not needed, leave blank.
            'allow_regex'  => [
                // '/^\/api\/v\d+\/.*$/',
            ],

            // Deny takes priority
            'deny_prefix'  => [
                '/.env',
                '/.git',
                '/vendor',
            ],

            // Deny regex (optional). If not needed, leave blank.
            'deny_regex'   => [
                'uri_deny', // link to pattern set (see patterns section)
            ],

            // Action to take when the URI is denied.
            'on_deny'      => 'block', // block the request

            // Reason to display when the URI is denied.
            'reason'       => 'URI is not allowed', // default reason

        ],

        /*
         * Path traversal
         */
        'path_traversal'   => [
            'class'    => PathTraversalModule::class,
            'targets'  => ['uri', 'query', 'body', 'cookies'],
            'patterns' => ['path_traversal'],
            'on_match' => 'block',
        ],

        /*
         * LFI
         */
        'lfi'              => [
            'class'    => LfiModule::class,
            'targets'  => ['query', 'body', 'cookies', 'uri'],
            'patterns' => ['lfi_files'],
            'on_match' => 'block',
        ],

        /*
         * RCE
         */
        'rce'              => [
            'class'    => RceModule::class,
            'targets'  => [
                'query',
                'body',
                'cookies',
                //'headers',
                'uri',
            ],
            'patterns' => ['rce_signatures'],
            'on_match' => 'block',
        ],

        /*
         * Bot/scanner detection by headers.
         */
        'bad_bots'         => [
            'class'    => HeaderModule::class,
            'headers'  => ['User-Agent'],
            'patterns' => [
                'bad_bots_ua', // link to pattern set
            ],
            'on_match' => 'challenge',
            'reason'   => 'Bot/scanner detected',
        ],

        /*
         * Rate limit.
         */
        'rate_limit'       => [
            'class'          => RateLimitModule::class,
            'limit'          => 120,
            'interval'       => 60,
            'key_by'         => 'ip', // 'ip+uri'
            'on_exceed'      => 'challenge',
            'reason'         => 'Rate limit exceeded',

            // optional:
            // 'storage_dir'    => __DIR__ . '/../storage/wafu-rl',
            'gc_probability' => 100, // 1/N queries will trigger GC (100 => 1%)
            'ttl_multiplier' => 5,   // ttl = interval * ttl_multiplier
        ],

        /*
         * 404 abuse detection.
         */
        'not_found_abuse'  => [
            'class'          => NotFoundAbuseModule::class,
            'threshold'      => 20,
            'interval'       => 300,
            'key_by'         => 'ip', // you can 'ip+uri' if you want to count separately for each URI
            'on_exceed'      => 'block',
            'reason'         => 'Too many 404 errors',
            'gc_probability' => 100,
            'ttl_multiplier' => 5,
        ],

        /*
         * SQL injection (regex patterns via set name).
         */
        'sql_injection'    => [
            'class'    => RegexMatchModule::class,
            'targets'  => ['query', 'body', 'cookies'],
            'patterns' => [
                'sql_keywords', // link to pattern set
            ],
            'on_match' => 'block',
            'reason'   => 'SQL injection detected',
        ],

        /*
         * XSS (regex patterns via set name).
         */
        'xss'              => [
            'class'    => RegexMatchModule::class,
            'targets'  => ['query', 'body', 'cookies'],
            'patterns' => [
                'xss_basic', // link to pattern set
            ],
            'on_match' => 'block',
            'reason'   => 'XSS detected',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Remote rules
    |--------------------------------------------------------------------------
    |
    | Allows ruleset retrieval via HTTP, caching on disk, and use without deployment.
    |
    | Kernel:
    | - downloads ruleset if needed (TTL/ETag)
    | - uses cache on error (if use_cache_on_error=true)
    | - merge_strategy:
    |       remote_wins: remote over local
    |       local_wins: local over remote
    |
    | IMPORTANT: The remote_rules section is always taken from the local config (for client control).
    */
    'remote_rules'            => [

        // Enable remote source rules download
        'enabled'            => false,

        // URL to ruleset (JSON)
        // An example of using your endpoint: 'https://waf.example.com/api/v1/rulesets/current',
        'endpoint'           => 'https://raw.githubusercontent.com/BespredeL/wafu/refs/heads/master/ruleset.json',

        // Authorization Headers (added to the request)
        'headers'            => [
            // 'X-WAF-KEY' => 'secret',
            // 'X-WAF-ENV' => 'production',
        ],

        // Disk cache
        'cache_dir'          => sys_get_temp_dir() . '/wafu-cache',
        'cache_file'         => 'ruleset.json',

        // If the remote server is unavailable, use the cache (if available)
        'use_cache_on_error' => true,

        // Force an upper limit on the TTL (0 = no limit).
        // The TTL is taken from ruleset['ttl'] and will be "clipped" to max_ttl.
        'max_ttl'            => 60 * 60 * 24,

        // Ruleset signature verification (optional, requires ext-openssl)
        'signature'          => [
            'enabled'    => true,
            'algo'       => 'rsa-sha256',
            'field'      => 'signature',
            'public_key' => <<<'KEY'
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAYEAr2wEWZG57Gj546TDesjb
zVhyhAilmhSHwdr8c8epFZDpBRvzUoF6zEINGP9cbuDM6r3Q7FL7glfeRNPfEDEY
7WcgZfqcnlmyRxLmWGVQZv7iqQqdNbPMQEc0Sf0HfitKsprFsX8CAPPsk8dNZUFa
iLp5T6K8qdQgbx2WeAw8yXKkXo8OHVOVbT+okTZkjl5nmbO0DdwpcHNpHUfWVoDZ
9PsPTSX42fQY68V0iwHnGfaVTj6Rv3GSMGahodo8T7QAXqLc94kVMyFZWkxdLz0W
FwcyvnwEepUZXVjagCUJ2KVzZ8sbLDjfoagOhQTHN0l3cwjCCR5nSdzdDYyHpzdv
INE+PB01EWvyxwL7530LVU9KhseAa+KIveMXD1GnS/Y8w3IX01msvjJ1Vp8gSMv7
x2dqYcX8VSP2CD2fxGt1gfLfEM3fNnlYUCl5X/5fFmHAik0CNyDqhb+tJSpHFyRr
w5TRxA8cplflj0JTzcnN+Tu7wyjjL2LYTTnsyMFWZC5VAgMBAAE=
-----END PUBLIC KEY-----
KEY,
        ],

        // remote_wins: remote over local
        // local_wins : local over remote
        'merge_strategy'     => 'remote_wins',
    ],
];