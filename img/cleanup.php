<?php
/**
 * cleanup.php — run periodically via cron (e.g. every 15 minutes) to keep
 * the flat-file store small on busier sites. Not strictly required —
 * gate.php already prunes opportunistically on ~0.5% of requests — but a
 * dedicated cron job keeps things tidy even during quiet periods.
 *
 * Example crontab entry (every 15 minutes):
 *   asterisk-slash-15 * * * * php /full/path/to/captcha-guard/cleanup.php >> /full/path/to/captcha-guard/storage/cleanup.log 2>&1
 */

namespace CaptchaGuard;

require __DIR__ . '/lib/Storage.php';

$config = require __DIR__ . '/config.php';
$storage = new Storage($config['storage_dir']);

$window = (int)$config['rate_limit']['window_seconds'];
$now = microtime(true);

$storage->mutate('rate_limit', function (array $data) use ($now, $window) {
    foreach ($data as $k => $timestamps) {
        $data[$k] = array_values(array_filter($timestamps, fn ($t) => $t > $now - $window));
        if (empty($data[$k])) {
            unset($data[$k]);
        }
    }
    return $data;
});

$storage->mutate('blocked_ips', function (array $data) use ($now) {
    foreach ($data as $k => $until) {
        if ($until < $now) {
            unset($data[$k]);
        }
    }
    return $data;
});

$storage->mutate('used_nonces', function (array $data) {
    $cutoff = time() - 3600;
    foreach ($data as $k => $t) {
        if ($t < $cutoff) {
            unset($data[$k]);
        }
    }
    return $data;
});

echo 'captcha-guard cleanup done at ' . date('c') . "\n";
