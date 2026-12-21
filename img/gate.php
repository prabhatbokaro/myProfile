<?php
/**
 * gate.php — drop-in anti-bot / rate-limit / CAPTCHA gate.
 * -----------------------------------------------------------------------
 * Include this at the very top of every page you want protected, before
 * any other output:
 *
 *     require __DIR__ . '/captcha-guard/gate.php';
 *
 * ...or auto-prepend it site-wide so you never have to edit individual
 * pages — see README.md for the Apache / PHP-FPM / nginx options.
 *
 * What it does, in order, for every gated request:
 *   1. Skips its own asset paths, whitelisted IPs, and verified search
 *      engine bots.
 *   2. Lets already-verified visitors straight through.
 *   3. Records the hit against the sliding-window rate limiter (which also
 *      groups by IP subnet to catch botnets spread across many addresses).
 *   4. If that IP is hard-banned, serves a 429 page and stops.
 *   5. If this request IS a CAPTCHA answer being submitted, checks it and
 *      stops (regardless of the rate-limit verdict — that's the whole
 *      point of the endpoint).
 *   6. Otherwise, if the request looked automated/malicious (bad user
 *      agent, missing headers, honeypot field filled in, SQLi/path-
 *      traversal-looking input) or tripped the soft rate limit, serves the
 *      CAPTCHA challenge page and stops.
 *   7. Otherwise returns control to the page that included it, which then
 *      renders normally.
 */

namespace CaptchaGuard;

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}

require __DIR__ . '/lib/Storage.php';
require __DIR__ . '/lib/Utils.php';
require __DIR__ . '/lib/RateLimiter.php';
require __DIR__ . '/lib/BotDetector.php';
require __DIR__ . '/lib/SlidingCaptcha.php';

$config = require __DIR__ . '/config.php';

// --- 0) Skip this toolkit's own excluded paths. -------------------------
$uri = $_SERVER['REQUEST_URI'] ?? '/';
foreach ($config['excluded_paths'] as $prefix) {
    if ($prefix !== '' && str_starts_with($uri, $prefix)) {
        return;
    }
}

$ip = Utils::clientIp($config['trusted_proxies'] ?? []);

// --- 1) Whitelisted IPs skip everything. --------------------------------
if (Utils::ipInWhitelist($ip, $config['ip_whitelist'])) {
    return;
}

$storage = new Storage($config['storage_dir']);
$botDetector = new BotDetector($config['bot_detection']);

// --- 2) Verified search engines skip everything (optional). -------------
if (!empty($config['allow_verified_search_engines']) && $botDetector->isVerifiedSearchEngine($ip)) {
    return;
}

// --- 3) Already verified this session/window? ---------------------------
if (is_human_already_verified($config)) {
    return;
}

// --- 4) Rate limiting — always record the hit first. ---------------------
$rateLimiter = new RateLimiter($storage, $config['rate_limit']);
$verdict = $rateLimiter->check($ip);

if ($verdict === RateLimiter::BLOCKED) {
    http_response_code(429);
    header('Retry-After: ' . (int)$config['rate_limit']['ban_seconds']);
    render_blocked_page();
    exit;
}

// --- 5) A CAPTCHA answer being submitted right now? Handle it and stop,
//        whether or not this IP would otherwise be challenged — that's
//        exactly what this request is trying to resolve. Banned IPs never
//        reach this branch (handled in step 4 above), so a ban can't be
//        bypassed by hitting the verify endpoint. ------------------------
if (isset($_GET['captcha_guard_action']) && $_GET['captcha_guard_action'] === 'verify') {
    handle_verification_request($config, $storage);
    exit;
}

// --- 6) Static bot heuristics + soft rate limit -> show the challenge. ---
$forceChallenge = $botDetector->isSuspicious();

if ($verdict === RateLimiter::CHALLENGE || $forceChallenge) {
    render_challenge_page($config);
    exit;
}

// --- 7) All clear — let the real page render. ----------------------------
return;

// =========================================================================
// Helpers (top-level function declarations are hoisted by PHP, so they can
// be defined below the code that calls them).
// =========================================================================

function is_human_already_verified(array $config): bool
{
    if (($config['verification']['mode'] ?? 'session') === 'session') {
        return !empty($_SESSION['captcha_guard_verified']);
    }
    $exp = $_SESSION['captcha_guard_verified_until'] ?? 0;
    return $exp > time();
}

function mark_verified(array $config): void
{
    if (($config['verification']['mode'] ?? 'session') === 'session') {
        $_SESSION['captcha_guard_verified'] = true;
    } else {
        $_SESSION['captcha_guard_verified_until'] = time() + (int)$config['verification']['verification_ttl_seconds'];
    }
}

function render_challenge_page(array $config): void
{
    $captcha = new SlidingCaptcha($config['secret_key'], $config['verification']);
    $challenge = $captcha->issue();
    $_SESSION['captcha_guard_pending'] = $challenge['token'];

    $returnTo = Utils::safeReturnTo($_SERVER['REQUEST_URI'] ?? '/');

    http_response_code(429);
    header('Retry-After: 5');
    include __DIR__ . '/templates/challenge.phtml';
}

function render_blocked_page(): void
{
    include __DIR__ . '/templates/blocked.phtml';
}

function handle_verification_request(array $config, Storage $storage): void
{
    header('Content-Type: application/json');

    $token = $_SESSION['captcha_guard_pending'] ?? '';
    $submittedX = (float)($_POST['x'] ?? -9999);
    $moveEvents = (int)($_POST['moves'] ?? 0);
    $returnTo = Utils::safeReturnTo($_POST['return_to'] ?? '/');

    if ($token === '') {
        echo json_encode(['ok' => false, 'error' => 'no_pending_challenge']);
        return;
    }

    $captcha = new SlidingCaptcha($config['secret_key'], $config['verification']);
    $payload = $captcha->verify($token, $submittedX, $moveEvents);

    $fresh = true;
    if ($payload !== null) {
        $storage->mutate('used_nonces', function (array $data) use ($payload, &$fresh) {
            $nonce = $payload['nonce'];
            if (isset($data[$nonce])) {
                $fresh = false;
                return $data;
            }
            $data[$nonce] = time();
            $cutoff = time() - 3600;
            foreach ($data as $k => $t) {
                if ($t < $cutoff) {
                    unset($data[$k]);
                }
            }
            return $data;
        });
    }

    $ok = ($payload !== null) && $fresh;

    $storage->mutate('verify_log', function (array $data) use ($ok) {
        $data[] = ['ip' => Utils::clientIp(), 'ts' => time(), 'result' => $ok ? 'pass' : 'fail'];
        return array_slice($data, -500); // keep the log bounded
    });

    if ($ok) {
        unset($_SESSION['captcha_guard_pending']);
        mark_verified($config);
        echo json_encode(['ok' => true, 'redirect' => $returnTo]);
    } else {
        echo json_encode(['ok' => false, 'error' => 'incorrect']);
    }
}
