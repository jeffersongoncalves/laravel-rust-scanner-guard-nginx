![Laravel Rust Scanner Guard nginx](banners/laravel-rust-scanner-guard-nginx.png)

# Laravel Rust Scanner Guard nginx

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-nginx?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-nginx/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-nginx/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-nginx/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-nginx?style=flat-square)](LICENSE.md)

nginx denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Writes every banned IP and `ip_blocklist` entry as an nginx `deny` line, so banned scanners are rejected by nginx before they reach the app.

```nginx
deny 185.177.72.0/24; # static
deny 203.0.113.7; # scanner_path, expires 2026-11-20T10:00:00Z
```

Rust port of [jeffersongoncalves/laravel-scanner-guard-nginx](https://github.com/jeffersongoncalves/laravel-scanner-guard-nginx). Same file, same lines, same env vars.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }
laravel-rust-scanner-guard-nginx = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-nginx" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);
        providers.add(laravel_rust_scanner_guard_nginx::ScannerGuardNginxServiceProvider);
    })
```

`include` the file from your nginx server block:

```nginx
server {
    include /var/www/app/storage/app/scanner-guard/denylist.conf;
    # ...
}
```

`scanner-guard:sync-denylist` now runs every minute, and right after every ban, unban and blocklist change.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SCANNER_GUARD_NGINX_PATH` | `storage/app/scanner-guard/denylist.conf` | Relative to the app's working directory |
| `SCANNER_GUARD_NGINX_RELOAD_COMMAND` | — | e.g. `sudo nginx -s reload` |

The file is only rewritten when its content changes, through a temp file renamed over the target, so nginx never reads a half-written list. nginx only re-reads an `include`d file on reload: the command runs after a write, never otherwise. A non-zero exit is logged, never returned, and every sync runs it again until it succeeds (a `.reload` file next to the list marks it). The app's user must be allowed to run it without a password, e.g. in `/etc/sudoers.d/scanner-guard`:

```
www-data ALL=NOPASSWD: /usr/sbin/nginx -s reload
```

In a container where the app can't signal nginx, leave the command unset and let a root process reload nginx when the file's mtime changes.

### Behind a proxy or CDN

`deny` matches `$remote_addr`. Behind Cloudflare or a load balancer, that is the proxy's IP unless you restore the client IP first with `set_real_ip_from` + `real_ip_header` (`CF-Connecting-IP` for Cloudflare), trusting only the proxy's ranges. Otherwise the denylist never matches a visitor.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
