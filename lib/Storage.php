<?php

namespace CaptchaGuard;

/**
 * Minimal, dependency-free JSON flat-file store with exclusive-lock
 * read-modify-write. One physical file per logical "table" (rate_limit,
 * blocked_ips, verify_log, used_nonces, ...). Good enough for small-to-medium
 * traffic on ordinary shared hosting; see README.md for when to graduate to
 * SQLite/Redis/MySQL instead.
 */
class Storage
{
    private string $dir;

    public function __construct(string $dir)
    {
        $this->dir = rtrim($dir, '/\\');
        if (!is_dir($this->dir)) {
            @mkdir($this->dir, 0700, true);
        }
    }

    private function path(string $table): string
    {
        // Guard against path traversal from a bad $table value.
        $safe = preg_replace('/[^a-zA-Z0-9_\-]/', '', $table);
        return $this->dir . '/' . $safe . '.json';
    }

    /**
     * Atomically read-modify-write a table under an exclusive lock so
     * concurrent requests never clobber each other's counters.
     *
     * @param callable(array):array $callback Receives current data, must
     *                                         return the new data to store.
     */
    public function mutate(string $table, callable $callback): array
    {
        $file = $this->path($table);
        $fh = @fopen($file, 'c+');
        if ($fh === false) {
            // Storage unavailable — fail open rather than 500 the whole
            // site. Whatever the callback would have computed still runs so
            // callers get a sane in-memory result for this one request.
            return $callback([]);
        }

        flock($fh, LOCK_EX);

        $raw = stream_get_contents($fh);
        $data = ($raw !== false && $raw !== '') ? json_decode($raw, true) : [];
        if (!is_array($data)) {
            $data = [];
        }

        $data = $callback($data);

        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data));
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);

        return $data;
    }

    public function read(string $table): array
    {
        $file = $this->path($table);
        if (!is_file($file)) {
            return [];
        }
        $fh = @fopen($file, 'r');
        if ($fh === false) {
            return [];
        }
        flock($fh, LOCK_SH);
        $raw = stream_get_contents($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        $data = json_decode((string)$raw, true);
        return is_array($data) ? $data : [];
    }
}
