<?php

namespace CaptchaGuard;

class RateLimiter
{
    public const OK = 'ok';
    public const CHALLENGE = 'challenge';
    public const BLOCKED = 'blocked';

    private Storage $storage;
    private array $cfg;

    public function __construct(Storage $storage, array $cfg)
    {
        $this->storage = $storage;
        $this->cfg = $cfg;
    }

    /**
     * Records this request and returns one of OK / CHALLENGE / BLOCKED,
     * based on how many requests this IP (and its /24 or /64 subnet) has
     * made in the configured sliding window.
     */
    public function check(string $ip): string
    {
        $now = microtime(true);
        $window = (int)$this->cfg['window_seconds'];
        $subnet = Utils::subnetKey($ip);

        // 1) Already under an active ban?
        $bans = $this->storage->read('blocked_ips');
        if (isset($bans[$ip]) && $bans[$ip] > $now) {
            return self::BLOCKED;
        }
        if ($subnet && isset($bans['subnet:' . $subnet]) && $bans['subnet:' . $subnet] > $now) {
            return self::BLOCKED;
        }

        // 2) Record this hit and prune old ones, atomically.
        $ipCount = 0;
        $subnetCount = 0;

        $this->storage->mutate('rate_limit', function (array $data) use ($ip, $subnet, $now, $window, &$ipCount, &$subnetCount) {
            $data[$ip] = $this->prune($data[$ip] ?? [], $now, $window);
            $data[$ip][] = $now;
            $ipCount = count($data[$ip]);

            if ($subnet) {
                $skey = 'subnet:' . $subnet;
                $data[$skey] = $this->prune($data[$skey] ?? [], $now, $window);
                $data[$skey][] = $now;
                $subnetCount = count($data[$skey]);
            }

            // Opportunistic full cleanup so the file doesn't grow forever
            // even for keys that stopped being active.
            if (random_int(1, 200) === 1) {
                $data = $this->pruneAll($data, $now, $window);
            }

            return $data;
        });

        $soft = (int)$this->cfg['soft_limit'];
        $hard = (int)$this->cfg['hard_limit'];
        $subnetMultiplier = !empty($this->cfg['subnet_grouping']) ? (float)$this->cfg['subnet_multiplier'] : null;

        // 3) Hard limit -> ban.
        if ($ipCount > $hard || ($subnetMultiplier && $subnetCount > $hard * $subnetMultiplier)) {
            $this->ban($ip, $subnet);
            return self::BLOCKED;
        }

        // 4) Soft limit -> challenge.
        if ($ipCount > $soft || ($subnetMultiplier && $subnetCount > $soft * $subnetMultiplier)) {
            return self::CHALLENGE;
        }

        return self::OK;
    }

    private function ban(string $ip, ?string $subnet): void
    {
        $until = microtime(true) + (int)$this->cfg['ban_seconds'];
        $this->storage->mutate('blocked_ips', function (array $data) use ($ip, $subnet, $until) {
            $data[$ip] = $until;
            if ($subnet) {
                $data['subnet:' . $subnet] = $until;
            }
            // Drop expired bans while we're here.
            $now = microtime(true);
            foreach ($data as $k => $v) {
                if ($v < $now) {
                    unset($data[$k]);
                }
            }
            return $data;
        });
    }

    private function prune(array $timestamps, float $now, int $window): array
    {
        return array_values(array_filter($timestamps, fn ($t) => $t > $now - $window));
    }

    private function pruneAll(array $data, float $now, int $window): array
    {
        foreach ($data as $k => $timestamps) {
            $data[$k] = $this->prune($timestamps, $now, $window);
            if (empty($data[$k])) {
                unset($data[$k]);
            }
        }
        return $data;
    }
}
