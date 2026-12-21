# CAPTCHA Guard — anti-bot / rate-limit gate for PHP sites

A dependency-free PHP toolkit that sits in front of your pages and:

1. Tracks how many requests each IP (and each IP's `/24`/`/64` subnet, to
   catch botnets spread across many addresses) makes in a sliding time
   window, and challenges or temporarily bans IPs that cross your
   thresholds.
2. Flags requests that look automated or malicious by their headers
   (missing/known-bot User-Agent, missing `Accept`), a honeypot form
   field, or SQLi/path-traversal-looking input.
3. Shows a self-contained, canvas-drawn "drag the puzzle piece into the
   gap" CAPTCHA to anything flagged or rate-limited, before letting the
   real page render. No GD/Imagick, no third-party CAPTCHA service, no
   external network calls.
4. Remembers verified visitors for the rest of their browser session (or a
   configurable time window — see `config.php`), so real visitors only see
   the check once.

Everything is flat-file (JSON) based, so it runs on ordinary shared PHP
hosting with no database setup. See **Scaling beyond flat files** below for
when to graduate to something else.

## Files

```
captcha-guard/
  config.php              — all tunables live here
  gate.php                — the drop-in entry point (require this)
  cleanup.php             — optional cron script to prune storage files
  lib/
    Storage.php            — flat-file JSON store with file locking
    Utils.php               — IP helpers (CIDR match, subnet grouping, safe redirects)
    RateLimiter.php          — sliding-window + subnet-aware rate limiting
    BotDetector.php          — header/UA/honeypot/pattern heuristics
    SlidingCaptcha.php       — signs & verifies the puzzle-piece challenge
  templates/
    challenge.phtml         — the CAPTCHA page (HTML + inline JS, canvas-drawn)
    blocked.phtml            — the "temporarily blocked" page
  storage/                 — runtime JSON data lives here (auto-created)
    .htaccess                — blocks direct web access to it (Apache)
demo-protected-page.php   — example page showing how to wire the gate in
```

## 1. Install

Upload the `captcha-guard/` folder to your server, alongside (or above) the
pages you want to protect.

**Before going live**, open `config.php` and:

- Set `secret_key` to a long random string (e.g. `bin2hex(random_bytes(32))`
  run once from a PHP shell) and keep it out of version control.
- Add your own IP (or office/VPN range) to `ip_whitelist` so you don't get
  challenged while testing and administering the site.
- Ideally move `storage_dir` outside your public web root (e.g. one level
  above `public_html/`). If your host only lets you write inside the web
  root, the included `storage/.htaccess` blocks direct HTTP access on
  Apache — but "outside the web root" is stronger.

## 2. Wire it into your pages

You have three options, from least to most invasive:

### Option A — per-page include (simplest, most control)

Add this as the **very first line** of every page you want protected,
before any HTML or other output:

```php
<?php
require __DIR__ . '/captcha-guard/gate.php';
?>
```

See `demo-protected-page.php` for a working example. Good when you only
want to protect specific pages (a contact form, a download link, an API
endpoint) rather than the whole site.

### Option B — whole site via Apache `auto_prepend_file` (mod_php)

If your PHP runs as an Apache module and `.htaccess` overrides are allowed
(`AllowOverride All` or at least `AllowOverride FileInfo`), add this to the
`.htaccess` in your site's document root (adjust the absolute path):

```apache
<IfModule mod_php.c>
    php_value auto_prepend_file "/absolute/path/to/captcha-guard/gate.php"
</IfModule>
<IfModule mod_php7.c>
    php_value auto_prepend_file "/absolute/path/to/captcha-guard/gate.php"
</IfModule>
<IfModule mod_php8.c>
    php_value auto_prepend_file "/absolute/path/to/captcha-guard/gate.php"
</IfModule>
```

Every `.php` file under that directory then runs the gate automatically —
you don't touch individual pages. Make sure `excluded_paths` in
`config.php` covers `captcha-guard/`'s own URL path so it can't gate
itself into a loop.

### Option C — whole site via PHP-FPM or nginx

`.htaccess` doesn't apply to PHP-FPM. Instead, either:

- **PHP-FPM pool config** (`/etc/php/*/fpm/pool.d/your-site.conf`):
  ```ini
  php_admin_value[auto_prepend_file] = /absolute/path/to/captcha-guard/gate.php
  ```
  then reload PHP-FPM.
- **nginx**, passed through to PHP-FPM:
  ```nginx
  location ~ \.php$ {
      fastcgi_param PHP_VALUE "auto_prepend_file=/absolute/path/to/captcha-guard/gate.php";
      # ... your existing fastcgi_pass / fastcgi_param lines ...
  }
  ```

If you're on shared hosting without access to FPM pool config or nginx
config, use Option A or ask your host whether `php.ini`'s
`auto_prepend_file` can be set per-directory.

## 3. Add the honeypot field to your real forms (optional but recommended)

Anywhere you have a form (contact form, signup, comments), add a hidden
field with the name configured in `bot_detection.honeypot_field`
(`website_url` by default) that real visitors never see or fill in:

```html
<input type="text" name="website_url" value="" autocomplete="off"
       style="position:absolute; left:-9999px" tabindex="-1" aria-hidden="true">
```

Simple bots that fill in every field on a form will trip this and get
challenged on their next request.

## 4. Optional: cron cleanup

`gate.php` already prunes expired entries opportunistically (roughly 1 in
200 requests), which is enough for most sites. On busier sites, add a cron
job to prune on a schedule instead:

```
*/15 * * * * php /absolute/path/to/captcha-guard/cleanup.php >> /absolute/path/to/captcha-guard/storage/cleanup.log 2>&1
```

## Tuning

All of this lives in `config.php`:

- `rate_limit.window_seconds` / `soft_limit` / `hard_limit` — how many
  requests per window before a visitor is challenged (soft) or banned
  outright (hard). Defaults (40/120 per 60s) are reasonable for a small
  content site; tighten for an API endpoint, loosen for a page that
  legitimately gets hit by lots of near-simultaneous requests (e.g. a page
  that loads many small assets through PHP).
- `rate_limit.subnet_multiplier` — how much more traffic a whole `/24`/`/64`
  subnet is allowed before it's treated as a coordinated source, relative
  to a single IP's limit.
- `verification.mode` — `session` (until the browser closes) or `timed`
  (a fixed number of seconds regardless of session).
- `bot_detection.*` — toggle individual heuristics if they cause false
  positives for your traffic (e.g. an internal tool that omits
  `Accept-Language`).
- `ip_whitelist` / `allow_verified_search_engines` — make sure your own
  access and legitimate crawlers are never blocked.

## Honest limitations

- **This is defense-in-depth, not a silver bullet.** The puzzle CAPTCHA's
  correct position has to be visible to a legitimate human, so it can't be
  cryptographically hidden from a determined scripted client either — its
  value is in combination with the timing/movement checks and, more
  importantly, with the rate limiter and bot-heuristics layers around it.
  A well-resourced, targeted attacker with a real browser (headless Chrome
  driven slowly and "humanly") can get through any client-side puzzle
  CAPTCHA. What this stops well: generic scripts, curl/requests-based
  scrapers, naive flooding, and casual bot traffic — which is the large
  majority of unwanted automated traffic on most sites.
- **Flat-file storage is single-server.** If you run multiple web servers
  behind a load balancer without a shared filesystem, each server has its
  own counters, effectively multiplying your thresholds by the number of
  servers. Fine for one server; for a multi-server setup, swap `Storage`
  for a shared backend (see below).
- **IP-based limiting is imperfect** for visitors behind carrier-grade NAT
  or corporate proxies, where many real users share one IP. The subnet
  grouping makes this slightly more likely to over-trigger for such users;
  raise `soft_limit`/`hard_limit` if you serve a lot of that kind of
  traffic.
- Trusting `X-Forwarded-For` is only safe when you list your actual
  reverse proxy/CDN in `trusted_proxies` — otherwise any visitor can spoof
  their apparent IP.

## Scaling beyond flat files

If you outgrow flat-file storage (high traffic, multiple web servers), the
only class you need to replace is `lib/Storage.php`. Keep its `mutate()`
and `read()` method signatures and swap the implementation for:

- **SQLite** (via PDO) — still no separate server process, but real
  indexed queries and easy expiry (`DELETE FROM ... WHERE ts < ?`).
- **Redis/Memcached** — best for high traffic and multi-server setups
  (`INCR` + `EXPIRE` map naturally onto the rate-limit counters).
- **MySQL/MariaDB** — if you already run one for your app, a single table
  with `(bucket, key, ts)` works, with a periodic `DELETE` for cleanup
  instead of `cleanup.php`.

Nothing else in `RateLimiter`, `BotDetector`, `SlidingCaptcha`, or
`gate.php` needs to change.
