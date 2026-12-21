<?php
/**
 * CAPTCHA / Anti-Bot Gate — configuration
 * -----------------------------------------------------------------------
 * Edit the values below, then see README.md for how to wire gate.php into
 * your site (per-page include, Apache auto_prepend_file, or PHP-FPM/nginx
 * auto_prepend_file).
 */

return [
    // Absolute path to the folder where runtime data (rate-limit counters,
    // temporary bans, verification logs) is stored as flat JSON files.
    // Ideally this lives OUTSIDE the public web root. If it must stay under
    // the web root, the bundled storage/.htaccess blocks direct access on
    // Apache — but moving it out entirely is stronger.
    'storage_dir' => __DIR__ . '/storage',

    // Secret used to sign CAPTCHA challenge tokens (HMAC-SHA256).
    // CHANGE THIS to a long random string and keep it out of version
    // control. Rotating it just invalidates any challenges currently in
    // flight — harmless.
    'secret_key' => 'CHANGE-ME-b7f1b3a1c9e94b1c9d9e6a2f7c4d8e21-please-rotate',

    // If your site sits behind a reverse proxy / load balancer / CDN
    // (Cloudflare, nginx, a caching layer, etc.), list its IP(s) here so
    // X-Forwarded-For is trusted ONLY when the immediate connection comes
    // from one of them. Leave empty if there's no proxy — trusting
    // X-Forwarded-For blindly lets any visitor spoof their IP.
    'trusted_proxies' => [
        // '203.0.113.5',
    ],

    // --- Rate limiting -------------------------------------------------
    'rate_limit' => [
        // Sliding window, in seconds, used for both thresholds below.
        'window_seconds' => 60,

        // Requests from one IP within the window before it starts being
        // shown a CAPTCHA (soft limit).
        'soft_limit' => 40,

        // Requests from one IP within the window before it is temporarily
        // blocked outright, no CAPTCHA offered (hard limit).
        'hard_limit' => 120,

        // How long a hard-limit ban lasts, in seconds.
        'ban_seconds' => 900, // 15 minutes

        // Also group requests by /24 (IPv4) or /64 (IPv6) subnet, to catch
        // botnets that spread requests across many IPs on the same network.
        // Thresholds for the subnet-wide count are each limit * multiplier.
        'subnet_grouping' => true,
        'subnet_multiplier' => 6,
    ],

    // --- Human verification ---------------------------------------------
    'verification' => [
        // How a passed verification is remembered:
        //   'session' -> only for the current PHP session (cleared when the
        //                browser closes / session cookie expires)
        //   'timed'   -> for verification_ttl_seconds regardless of session
        'mode' => 'session',
        'verification_ttl_seconds' => 3600,

        // Challenge token lifetime — how long a visitor has to solve it.
        'challenge_ttl_seconds' => 180,

        // A solve must take between these many seconds. Too fast implies a
        // scripted submit; too slow means the token is stale.
        'min_solve_seconds' => 0.6,
        'max_solve_seconds' => 120,

        // The dropped puzzle piece must land within this many pixels of the
        // true slot to pass.
        'tolerance_px' => 6,
    ],

    // --- Bot / malicious-request heuristics ------------------------------
    'bot_detection' => [
        'block_known_bot_agents' => true,
        'require_accept_header' => true,
        'require_accept_language' => false, // some privacy browsers omit it
        'honeypot_field' => 'website_url',   // add a hidden field with this
                                              // name to your real HTML forms;
                                              // bots that auto-fill every
                                              // field will trip it
        'block_suspicious_patterns' => true, // path traversal / SQLi-looking
                                              // query strings and bodies
    ],

    // IPs / CIDR ranges that always skip the gate entirely (your own
    // office/VPN IP, uptime monitors, internal health checks, etc).
    'ip_whitelist' => [
        '127.0.0.1',
        '::1',
        // '203.0.113.10',
        // '198.51.100.0/24',
    ],

    // Let verified good search-engine bots (Googlebot, Bingbot, ...) through
    // without a CAPTCHA, confirmed via a reverse-DNS + forward-DNS check
    // (a couple of extra DNS lookups on their first hit; cheap in practice).
    'allow_verified_search_engines' => true,

    // Request paths that are never gated. Matched as a prefix against
    // $_SERVER['REQUEST_URI']. Keep this pointed at wherever you place this
    // toolkit so its own pages/requests are never gated by themselves.
    'excluded_paths' => [
        '/captcha-guard/',
        '/robots.txt',
        '/favicon.ico',
    ],
];
