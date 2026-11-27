=== Change My Host — Pre-Migration & Speed Check ===
Contributors: brandrap
Tags: migration, hosting, dns, speed, security
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Read-only pre-migration checklist inside wp-admin: check WordPress/PHP readiness locally, or inspect host, DNS, MX/SPF/DMARC, security headers, and TTFB on click.

== Description ==

Planning to switch WordPress hosts without downtime or lost email? **Change My Host — Pre-Migration & Speed Check** adds a lightweight screen under **Tools -> Host & Migration Check** so you can verify everything before touching DNS:

* **Local WordPress Snapshot (zero external calls):** Checks WordPress version, PHP version, active theme & plugin count, database footprint, HTTPS URL, and WP-Cron configuration.
* **Opt-In Live Infrastructure Audit (button-click only):** Queries public DNS, MX, SPF/DMARC, HTTP->HTTPS redirect chain, 6 security headers (`HSTS`, `CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`), WordPress `xmlrpc.php` / user API exposure, and live server TTFB, then grades the site **A–F**.
* **Email Safety Alerts:** Warns before canceling an old host when MX records still point to cPanel or shared hosting mail servers.

Built with zero tracking, zero background cron jobs, zero frontend assets, and zero database schema changes.

== External Services ==

This plugin never phones home in the background. When an administrator explicitly clicks **Run Live Host, Email & Security Check**, the plugin sends one HTTPS GET request containing only the entered public domain name to the Change My Host public lookup endpoint:

* **Service:** Change My Host Public Lookup API (`https://changemyhost.com/api/lookup`)
* **Data sent:** Only the public domain name shown in the input field when clicked.
* **Privacy policy:** [https://changemyhost.com/privacy/](https://changemyhost.com/privacy/)
* **Terms of service:** [https://changemyhost.com/terms/](https://changemyhost.com/terms/)

== Installation ==

1. Upload the `change-my-host-pre-migration-speed-check` folder to `/wp-content/plugins/`, or upload `change-my-host-pre-migration-speed-check.zip` in **Plugins -> Add New -> Upload Plugin**.
2. Activate the plugin through the **Plugins** menu in WordPress.
3. Open **Tools -> Host & Migration Check** inside wp-admin.

== Changelog ==

= 1.0.0 =
* Initial release: local WP/PHP/database/HTTPS snapshot, opt-in live A–F host & security audit, and email MX/SPF/DMARC readiness alerts.
