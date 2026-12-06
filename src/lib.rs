//! nginx denylist sink for `laravel-rust-scanner-guard`: every banned IP and `ip_blocklist`
//! entry as an nginx `deny` line, so banned scanners stop at nginx.

use std::path::PathBuf;

use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel_rust_scanner_guard::{
    DenylistEntry, DenylistSink, ScannerGuard, SinkFuture, comment, sync_file,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NginxConfig {
    /// `SCANNER_GUARD_NGINX_PATH`, default `storage/app/scanner-guard/denylist.conf` (relative to
    /// the working directory). `include` it from the server block.
    pub path: PathBuf,
    /// `SCANNER_GUARD_NGINX_RELOAD_COMMAND`, e.g. `sudo nginx -s reload`. `None` = no reload.
    pub reload_command: Option<String>,
}

impl Default for NginxConfig {
    fn default() -> Self {
        Self {
            path: "storage/app/scanner-guard/denylist.conf".into(),
            reload_command: None,
        }
    }
}

/// `deny <ip>; # <reason>[, expires <time>]` per entry.
#[must_use]
pub fn contents(entries: &[DenylistEntry]) -> String {
    entries
        .iter()
        .map(|entry| format!("deny {}; {}\n", entry.ip, comment(entry)))
        .collect()
}

pub struct NginxSink {
    config: NginxConfig,
}

impl NginxSink {
    #[must_use]
    pub fn new(config: NginxConfig) -> Self {
        Self { config }
    }
}

impl DenylistSink for NginxSink {
    fn name(&self) -> &str {
        "nginx"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            sync_file(
                &self.config.path,
                &contents(entries),
                self.config.reload_command.as_deref(),
            )
        })
    }
}

/// Reads `SCANNER_GUARD_NGINX_*` and adds [`NginxSink`] to the registered `ScannerGuard`.
pub struct ScannerGuardNginxServiceProvider;

impl ServiceProvider for ScannerGuardNginxServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        config.set(NginxConfig {
            path: filled("SCANNER_GUARD_NGINX_PATH")
                .map_or_else(|| NginxConfig::default().path, PathBuf::from),
            reload_command: filled("SCANNER_GUARD_NGINX_RELOAD_COMMAND"),
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<NginxConfig>().clone();
        app.resolve::<ScannerGuard>()
            .await?
            .add_sink(NginxSink::new(config));
        Ok(())
    }
}
