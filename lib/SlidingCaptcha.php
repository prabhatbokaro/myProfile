<?php

namespace CaptchaGuard;

/**
 * Server-side half of the "drag the puzzle piece into the gap" CAPTCHA.
 * The picture itself is drawn entirely client-side on a <canvas> (see
 * templates/challenge.phtml) — no GD/Imagick dependency. This class only
 * issues and checks the signed challenge: where the gap really is, how long
 * the visitor is allowed to take, and (via the nonce) that the same solved
 * challenge can't be replayed.
 *
 * Honest limitation: because the visitor has to be able to see and match
 * the target position, that position can't be kept secret from a
 * sufficiently motivated scripted client either — the real anti-bot value
 * here is layered with the timing/movement checks and, more importantly,
 * with RateLimiter and BotDetector. Treat this as one layer of a
 * defense-in-depth setup, not a silver bullet.
 */
class SlidingCaptcha
{
    private string $secret;
    private array $cfg;

    public function __construct(string $secret, array $cfg)
    {
        $this->secret = $secret;
        $this->cfg = $cfg;
    }

    /** Creates a new challenge: canvas size, gap position, and a signed token. */
    public function issue(): array
    {
        $canvasWidth = 300;
        $canvasHeight = 150;
        $pieceSize = 42;

        $targetX = random_int($pieceSize + 20, $canvasWidth - $pieceSize - 10);
        $targetY = random_int(20, $canvasHeight - $pieceSize - 20);
        $issuedAt = microtime(true);
        $expiresAt = $issuedAt + (int)$this->cfg['challenge_ttl_seconds'];
        $nonce = bin2hex(random_bytes(8));

        $payload = [
            'x' => $targetX,
            'y' => $targetY,
            'w' => $canvasWidth,
            'h' => $canvasHeight,
            'p' => $pieceSize,
            'iat' => $issuedAt,
            'exp' => $expiresAt,
            'nonce' => $nonce,
        ];

        return [
            'token' => $this->sign($payload),
            'canvas_width' => $canvasWidth,
            'canvas_height' => $canvasHeight,
            'piece_size' => $pieceSize,
            'target_x' => $targetX,
            'target_y' => $targetY,
        ];
    }

    /**
     * Verifies a submitted solution and returns the decoded token payload on
     * success (so the caller can check/record the nonce for replay
     * protection), or null on any failure.
     *
     * @param float $submittedX  Where the visitor dropped the piece.
     * @param int   $moveEvents  Count of pointer-move/slider-input samples
     *                           captured while dragging. A real drag
     *                           naturally produces several; a single
     *                           scripted jump produces almost none.
     */
    public function verify(string $token, float $submittedX, int $moveEvents): ?array
    {
        $payload = $this->unsign($token);
        if ($payload === null) {
            return null;
        }

        $now = microtime(true);
        if ($now > $payload['exp']) {
            return null; // expired
        }

        $elapsed = $now - $payload['iat'];
        if ($elapsed < (float)$this->cfg['min_solve_seconds'] || $elapsed > (float)$this->cfg['max_solve_seconds']) {
            return null;
        }

        if ($moveEvents < 4) {
            return null; // too few movement samples => likely scripted
        }

        $tolerance = (int)$this->cfg['tolerance_px'];
        if (abs($submittedX - $payload['x']) > $tolerance) {
            return null;
        }

        return $payload;
    }

    private function sign(array $payload): string
    {
        $json = json_encode($payload);
        $b64 = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
        $mac = hash_hmac('sha256', $b64, $this->secret);
        return $b64 . '.' . $mac;
    }

    private function unsign(string $token): ?array
    {
        $parts = explode('.', $token, 2);
        if (count($parts) !== 2) {
            return null;
        }
        [$b64, $mac] = $parts;
        $expected = hash_hmac('sha256', $b64, $this->secret);
        if (!hash_equals($expected, $mac)) {
            return null;
        }
        $json = base64_decode(strtr($b64, '-_', '+/'));
        $payload = json_decode((string)$json, true);
        return is_array($payload) ? $payload : null;
    }
}
