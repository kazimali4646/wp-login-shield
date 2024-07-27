# WP Login Shield

Basic brute-force protection for the WordPress login, with no external service and no extra database tables.

## Features

- Locks an IP out after a set number of failed logins (default: 5 tries, 20 minutes)
- One generic error message, so attackers can't tell whether a username exists
- Disables XML-RPC and removes the `X-Pingback` header
- Optional email to the admin on each lockout
- IP allowlist, so you can't lock yourself out
- Log of the last 100 lockouts under **Settings → Login Shield**

## Behind a proxy or CDN?

By default only `REMOTE_ADDR` is trusted, because forwarded headers can be faked. If your site sits behind Cloudflare or a load balancer, tell the plugin which header to read:

```php
add_filter( 'wpls_client_ip', function ( $ip ) {
    return $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $ip;
} );
```

## Install

1. Copy to `wp-content/plugins/wp-login-shield`
2. Activate it
3. Review **Settings → Login Shield** and add your own IP to the allowlist

## Requirements

- Requires: WordPress 6.0+, PHP 7.4+
- Tested up to: WordPress 6.6

## License

GPL-2.0-or-later
