<?php

namespace CaptchaGuard;

class BotDetector
{
    private array $cfg;

    /** Fairly conservative list of automation/tooling signatures — extend as you learn your own traffic. */
    private const BOT_UA_PATTERNS = [
        'curl', 'wget', 'python-requests', 'python-urllib', 'scrapy', 'httpclient',
        'okhttp', 'go-http-client', 'libwww-perl', 'phantomjs', 'headlesschrome',
        'node-fetch', 'axios', 'java/', 'aiohttp', 'winhttp',
        'masscan', 'nmap', 'sqlmap', 'nikto', 'zgrab', 'censys',
        'bot', 'spider', 'crawler',
    ];

    /** Legitimate crawlers we do NOT want flagged as bad bots by keyword alone. */
    private const KNOWN_GOOD_BOTS = [
        'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
        'yandexbot', 'applebot', 'facebookexternalhit', 'twitterbot', 'linkedinbot',
    ];

    public function __construct(array $cfg)
    {
        $this->cfg = $cfg;
    }

    /** True if the request looks automated/malicious by static heuristics (not rate-based). */
    public function isSuspicious(): bool
    {
        $ua = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');

        if ($ua === '') {
            return true; // real browsers always send one
        }

        if (!empty($this->cfg['block_known_bot_agents']) && $this->looksLikeBadBot($ua)) {
            return true;
        }

        if (!empty($this->cfg['require_accept_header']) && empty($_SERVER['HTTP_ACCEPT'])) {
            return true;
        }

        if (!empty($this->cfg['require_accept_language']) && empty($_SERVER['HTTP_ACCEPT_LANGUAGE'])) {
            return true;
        }

        if (!empty($this->cfg['honeypot_field'])) {
            $field = $this->cfg['honeypot_field'];
            if (!empty($_POST[$field]) || !empty($_GET[$field])) {
                return true; // a hidden field only a bot would fill in
            }
        }

        if (!empty($this->cfg['block_suspicious_patterns']) && $this->hasMaliciousPattern()) {
            return true;
        }

        return false;
    }

    private function looksLikeBadBot(string $ua): bool
    {
        foreach (self::KNOWN_GOOD_BOTS as $good) {
            if (str_contains($ua, $good)) {
                return false; // isVerifiedSearchEngine() decides these separately
            }
        }
        foreach (self::BOT_UA_PATTERNS as $pattern) {
            if (str_contains($ua, $pattern)) {
                return true;
            }
        }
        return false;
    }

    private function hasMaliciousPattern(): bool
    {
        // Match against decoded values, not re-encoded ones: http_build_query()
        // would turn spaces into "+" and quotes into "%27", which silently
        // defeats \s-based and literal-character patterns below.
        $subject = urldecode($_SERVER['REQUEST_URI'] ?? '')
            . ' ' . $this->flatten($_GET)
            . ' ' . $this->flatten($_POST);

        $patterns = [
            '/\.\.\//',                  // path traversal
            '/<script/i',                // naive XSS probe
            '/union\s+select/i',         // SQL injection
            '/base64_decode\s*\(/i',
            '/etc\/passwd/i',
            '/wp-login\.php|wp-admin/i', // generic CMS probing (skip this line if you *are* on WordPress)
        ];
        foreach ($patterns as $p) {
            if (preg_match($p, $subject)) {
                return true;
            }
        }
        return false;
    }

    /** Recursively joins an array of request values (already URL-decoded by PHP) into one string to scan. */
    private function flatten($value): string
    {
        if (is_array($value)) {
            $out = '';
            foreach ($value as $v) {
                $out .= ' ' . $this->flatten($v);
            }
            return $out;
        }
        return (string)$value;
    }

    /**
     * Confirms a claimed search-engine UA via reverse-DNS + forward-DNS
     * ("does this IP really belong to Google/Bing/etc"). A couple of DNS
     * lookups, so only worth doing once the UA already claims to be one.
     */
    public function isVerifiedSearchEngine(string $ip): bool
    {
        $ua = strtolower($_SERVER['HTTP_USER_AGENT'] ?? '');
        $claims = false;
        foreach (self::KNOWN_GOOD_BOTS as $good) {
            if (str_contains($ua, $good)) {
                $claims = true;
                break;
            }
        }
        if (!$claims) {
            return false;
        }

        $host = @gethostbyaddr($ip);
        if (!$host || $host === $ip) {
            return false;
        }
        $verified = @gethostbyname($host);
        return $verified === $ip;
    }
}
