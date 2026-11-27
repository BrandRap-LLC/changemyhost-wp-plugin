# Change My Host — WordPress Pre-Migration Speed & Host Check Plugin

[![Change My Host Grade](https://changemyhost.com/api/badge?site=changemyhost.com)](https://changemyhost.com/audit/?site=changemyhost.com)

Lightweight, read-only WordPress plugin (`v1.0.1`) that adds **Tools → Host & Migration Check** inside `wp-admin`.

## What It Checks

- Queries `https://changemyhost.com/api/lookup` on demand when an administrator clicks **Run Check** to inspect your live hosting provider, CDN/WAF, nameservers, MX email provider, SPF/DMARC records, SSL/HTTPS redirect status, and server TTFB speed before switching hosts.
- Surfaces migration risk alerts (mail hosted on the old web host, missing DMARC, slow TTFB) with one-click deep links to the full web audit (`https://changemyhost.com/audit/`).

## Privacy & Database Safety

- **Zero background calls:** Never runs on the frontend or cron; only executes when clicked in `wp-admin`.
- **Zero persistent database bloat:** Does not write options, tables, or post meta; cleans up completely on uninstall (`uninstall.php`).

## Installation

- **WordPress.org:** Submitted under `brandrap` (in plugin review queue).
- **Manual ZIP install:** Download [dist/change-my-host-pre-migration-speed-check.zip](dist/change-my-host-pre-migration-speed-check.zip) and upload in **Plugins → Add New → Upload Plugin**, or check any site directly at https://changemyhost.com/tools/.

## Package Locally

```sh
mkdir -p dist && cd change-my-host-pre-migration-speed-check && zip -r ../dist/change-my-host-pre-migration-speed-check.zip .
```
