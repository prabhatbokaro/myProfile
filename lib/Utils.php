<?php

namespace CaptchaGuard;

class Utils
{
    /**
     * Best-effort real client IP. Only trusts X-Forwarded-For when the
     * immediate connection (REMOTE_ADDR) is one of $trustedProxies —
     * otherwise it's trivial for any visitor to spoof that header.
     */
    public static function clientIp(array $trustedProxies = []): string
    {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';

        if (!empty($trustedProxies) && in_array($remote, $trustedProxies, true)) {
            $xff = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
            if ($xff !== '') {
                // The first entry is the original client.
                $parts = array_map('trim', explode(',', $xff));
                $candidate = $parts[0];
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    return $candidate;
                }
            }
        }
        return $remote;
    }

    /** Groups an IP into its /24 (IPv4) or /64 (IPv6) subnet, for botnet-wide rate limiting. */
    public static function subnetKey(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            if (count($parts) === 4) {
                return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0/24';
            }
        } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $bin = @inet_pton($ip);
            if ($bin !== false) {
                $prefix = substr($bin, 0, 8) . str_repeat("\0", 8);
                return bin2hex($prefix) . '/64';
            }
        }
        return null;
    }

    public static function ipInWhitelist(string $ip, array $whitelist): bool
    {
        foreach ($whitelist as $entry) {
            if (strpos($entry, '/') !== false) {
                if (self::ipInCidr($ip, $entry)) {
                    return true;
                }
            } elseif ($entry === $ip) {
                return true;
            }
        }
        return false;
    }

    public static function ipInCidr(string $ip, string $cidr): bool
    {
        $piece = explode('/', $cidr);
        $subnet = $piece[0] ?? null;
        $bits = $piece[1] ?? null;
        if ($bits === null || !filter_var($ip, FILTER_VALIDATE_IP) || !filter_var($subnet, FILTER_VALIDATE_IP)) {
            return false;
        }
        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }
        $bits = (int)$bits;
        $bytes = intdiv($bits, 8);
        $remBits = $bits % 8;

        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = chr((0xFF << (8 - $remBits)) & 0xFF);
            if ((substr($ipBin, $bytes, 1) & $mask) !== (substr($subBin, $bytes, 1) & $mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Only allows an internal, relative redirect target ("/some/page") to
     * prevent an open-redirect via a crafted return_to value.
     */
    public static function safeReturnTo(?string $path): string
    {
        if ($path === null || $path === '' || $path[0] !== '/') {
            return '/';
        }
        if (isset($path[1]) && $path[1] === '/') {
            return '/'; // protocol-relative ("//evil.com") — reject
        }
        if (preg_match('#^[a-zA-Z][a-zA-Z0-9+.\-]*://#', $path)) {
            return '/'; // absolute URL smuggled in — reject
        }
        return $path;
    }
}
