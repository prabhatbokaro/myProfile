# Cloudflare Pages settings

Recorded on 22 December 2026 from the live project. Secret values are not included.

- Project: `prabhat-kumar-bi`
- Address: https://prabhat-kumar-bi.pages.dev/
- Compatibility date: `2026-12-01`
- Deployment: direct upload (not connected to Git)

## Variables and secrets (production)

| Name | Type |
|---|---|
| `HOST` | Text: `prabhat-kumar-bi.pages.dev` |
| `TURNSTILE_SITEKEY` | Text |
| `TURNSTILE_SECRET` | Secret, stored only in Cloudflare |
| `PASS_SECRET` | Secret, stored only in Cloudflare |

## D1 database (binding `DB`)

```sql
CREATE TABLE hits (k TEXT PRIMARY KEY, t1 INTEGER NOT NULL, t2 INTEGER NOT NULL, t3 INTEGER NOT NULL, t4 INTEGER NOT NULL, t5 INTEGER NOT NULL) WITHOUT ROWID;
```

## Missing from this repository

The live site runs a Pages Function that provides the human check, hourly
limit and security headers. Its source code is not in this repository.
Deploying these files alone would publish the site without that protection.
