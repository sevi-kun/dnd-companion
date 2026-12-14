//! Configuration for dnd-companion, loaded from an optional `.env` file plus
//! environment overrides (spec §5.1). The env-var contract is
//! `deploy/.env.example`; precedence per that contract:
//! explicit key > derived value > built-in default.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use dnd_companion_core::Ruleset;
use dnd_companion_index::SourceProvider;
use url::Url;

/// Raw parsed env-var name prefixes used by the loader.
const ENV_HTTP_ADDR: &str = "DND_HTTP_ADDR";
const ENV_PUBLIC_BASE_URL: &str = "DND_PUBLIC_BASE_URL";
const ENV_TRUSTED_PROXY: &str = "DND_TRUSTED_PROXY";
const ENV_DATA_DIR: &str = "DND_DATA_DIR";
const ENV_DATABASE_URL: &str = "DND_DATABASE_URL";
const ENV_LLM_ENDPOINT: &str = "DND_LLM_ENDPOINT";
const ENV_LLM_MODEL: &str = "DND_LLM_MODEL";
const ENV_LLM_EMBED_MODEL: &str = "DND_LLM_EMBED_MODEL";
const ENV_LLM_TIMEOUT_SECS: &str = "DND_LLM_TIMEOUT_SECS";
const ENV_LLM_EMBEDDINGS_ENABLED: &str = "DND_LLM_EMBEDDINGS_ENABLED";
const ENV_SILVERBULLET_URL: &str = "DND_SILVERBULLET_URL";
const ENV_SILVERBULLET_AUTH_TOKEN: &str = "DND_SILVERBULLET_AUTH_TOKEN";
const ENV_SILVERBULLET_MCP_URL: &str = "DND_SILVERBULLET_MCP_URL";
const ENV_SILVERBULLET_MCP_TOKEN: &str = "DND_SILVERBULLET_MCP_TOKEN";
const ENV_DOCS_2014_URL: &str = "DND_DOCS_2014_URL";
const ENV_DOCS_2024_URL: &str = "DND_DOCS_2024_URL";
const ENV_RULES_SOURCES_2014: &str = "DND_RULES_SOURCES_2014";
const ENV_RULES_SOURCES_2024: &str = "DND_RULES_SOURCES_2024";
/// Extra source providers (`path|ruleset|tag;path|ruleset|tag…`) — the
/// ADR-007 homebrew seam (M6 adds drop folders through this key alone).
const ENV_RULES_SOURCES_EXTRA: &str = "DND_RULES_SOURCES_EXTRA";

/// Configuration for the (future, M4) Ollama connection. Parsed and
/// validated from M1 on so deployment errors surface early; nothing calls
/// the endpoint yet.
#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub endpoint: Url,
    pub model: String,
    /// Embedding model for the optional vector search (defaults to `model`).
    pub embed_model: String,
    pub timeout_secs: u64,
    pub embeddings_enabled: bool,
}

/// Configuration for the SilverBullet stack: the browser-facing space is
/// reverse-proxied under `/notes/` (ADR-002); the REST/MCP clients are used
/// from M5 on. The tokens are loaded and kept here from M1 so a broken
/// deployment surfaces at startup, not in M5.
#[derive(Debug, Clone)]
#[allow(dead_code)] // token fields are read by the M5 notes/MCP clients
pub struct NotesConfig {
    pub silverbullet_url: Url,
    pub silverbullet_auth_token: Option<String>,
    pub silverbullet_mcp_url: Url,
    pub silverbullet_mcp_token: Option<String>,
}

/// Rules-index source providers (ADR-007, M3): a configured list of
/// directory + ruleset + source tag. The two canonical 5e.tools
/// providers come from their dedicated keys; extra providers (the
/// homebrew seam) come from `DND_RULES_SOURCES_EXTRA`.
#[derive(Debug, Clone)]
pub struct RulesSources {
    pub providers: Vec<SourceProvider>,
}

/// Upstreams for the same-origin docs proxy (ADR-002): one static server
/// per 5e.tools edition, reached over the internal network.
#[derive(Debug, Clone)]
pub struct DocsConfig {
    pub url_2014: Url,
    pub url_2024: Url,
}

/// The full application configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address the axum server binds (inside the container).
    pub http_addr: SocketAddr,
    /// Absolute public base URL as seen from the browser (no trailing slash).
    pub public_base_url: Url,
    /// Trust `X-Forwarded-*` headers (only enable behind the reverse proxy).
    pub trusted_proxy: bool,
    /// Bind-mounted directory for the SQLite database and exported sheets.
    pub data_dir: PathBuf,
    /// sqlx connect string; derived from `data_dir` unless set explicitly.
    pub database_url: String,
    pub llm: LlmConfig,
    pub notes: NotesConfig,
    pub docs: DocsConfig,
    pub rules_sources: RulesSources,
}

impl Config {
    /// Loads an optional `.env` file (never overriding real environment
    /// variables), then reads the configuration per the documented
    /// precedence rules.
    pub fn load() -> Result<Self> {
        // dotenvy does not overwrite already-set variables, so environment
        // always wins over the file, as documented.
        let _ = dotenvy::dotenv();

        let http_addr: SocketAddr = env_or(ENV_HTTP_ADDR, "0.0.0.0:8088")
            .parse()
            .with_context(|| format!("{ENV_HTTP_ADDR} must be host:port"))?;

        let public_base_url =
            parse_base_url(&env_or(ENV_PUBLIC_BASE_URL, "https://dnd.example.com"))?;

        let trusted_proxy = parse_bool(&env_or(ENV_TRUSTED_PROXY, "false"), ENV_TRUSTED_PROXY)?;

        let data_dir = PathBuf::from(env_or(ENV_DATA_DIR, "/var/lib/dnd-companion"));

        // Derived key (see deploy/.env.example): DND_DATABASE_URL defaults to
        // sqlite://$DND_DATA_DIR/dnd-companion.db?mode=rwc.
        let database_url = env_or(
            ENV_DATABASE_URL,
            &format!("sqlite://{}/dnd-companion.db?mode=rwc", data_dir.display()),
        );

        let model = env_or(ENV_LLM_MODEL, "example-model");
        let llm = LlmConfig {
            endpoint: parse_http_url(&env_or(
                ENV_LLM_ENDPOINT,
                "http://ollama.internal.example:11434",
            ))?,
            embed_model: env_or(ENV_LLM_EMBED_MODEL, &model),
            model,
            timeout_secs: env_or(ENV_LLM_TIMEOUT_SECS, "60")
                .parse()
                .context("DND_LLM_TIMEOUT_SECS must be a number of seconds")?,
            embeddings_enabled: parse_bool(
                &env_or(ENV_LLM_EMBEDDINGS_ENABLED, "false"),
                ENV_LLM_EMBEDDINGS_ENABLED,
            )?,
        };

        let notes = NotesConfig {
            silverbullet_url: parse_http_url(&env_or(
                ENV_SILVERBULLET_URL,
                "http://silverbullet.internal.example:8092",
            ))?,
            silverbullet_auth_token: non_empty_opt(std::env::var(ENV_SILVERBULLET_AUTH_TOKEN).ok()),
            silverbullet_mcp_url: parse_http_url(&env_or(
                ENV_SILVERBULLET_MCP_URL,
                "http://silverbullet-mcp.internal.example:8093",
            ))?,
            silverbullet_mcp_token: non_empty_opt(std::env::var(ENV_SILVERBULLET_MCP_TOKEN).ok()),
        };

        let rules_sources = RulesSources {
            providers: rules_providers_from_env()?,
        };

        let docs = DocsConfig {
            url_2014: parse_http_url(&env_or(
                ENV_DOCS_2014_URL,
                "http://5etools-2014.internal.example:8090",
            ))?,
            url_2024: parse_http_url(&env_or(
                ENV_DOCS_2024_URL,
                "http://5etools-2024.internal.example:8091",
            ))?,
        };

        Ok(Config {
            http_addr,
            public_base_url,
            trusted_proxy,
            data_dir,
            database_url,
            llm,
            notes,
            docs,
            rules_sources,
        })
    }

    /// Cookie `Secure` flag: set when the public URL is https (the deployment
    /// always terminates TLS at the reverse proxy); plain-http is only for
    /// local development, where Secure cookies would never be sent back.
    pub fn cookie_secure(&self) -> bool {
        self.public_base_url.scheme() == "https"
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

/// Builds the source-provider list (ADR-007): the two canonical 5e.tools
/// providers (one per edition, from their dedicated keys) plus any
/// `path|ruleset|tag` specs in `DND_RULES_SOURCES_EXTRA` (the homebrew
/// seam). Provider directories need not exist at startup — a re-index
/// reports them — but tag/directory validation fails fast here.
fn rules_providers_from_env() -> Result<Vec<SourceProvider>> {
    providers_from_specs(
        &env_or(ENV_RULES_SOURCES_2014, "/srv/5etools-2014"),
        &env_or(ENV_RULES_SOURCES_2024, "/srv/5etools-2024"),
        &env_or(ENV_RULES_SOURCES_EXTRA, ""),
    )
}

/// Pure provider-list builder (unit-tested): the canonical 5e.tools
/// providers plus the `;`-separated `path|ruleset|tag` extra specs —
/// the ADR-007 homebrew drop-folder seam. Tags must be distinct across
/// providers (a collision would make entity provenance ambiguous) and
/// distinct from the canonical provider tags by construction
/// (`5etools-2014` / `5etools-2024` are already taken by the canonical
/// two; `validate_providers` rejects the duplicate loudly).
fn providers_from_specs(
    dir_2014: &str,
    dir_2024: &str,
    extra: &str,
) -> Result<Vec<SourceProvider>> {
    let mut providers = vec![
        SourceProvider::new(dir_2014, Ruleset::V2014, "5etools-2014")?,
        SourceProvider::new(dir_2024, Ruleset::V2024, "5etools-2024")?,
    ];
    for spec in extra.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = spec.split('|').map(str::trim).collect();
        if parts.len() != 3 {
            bail!("extra source entries must be path|ruleset|tag (got {spec:?})");
        }
        let ruleset = Ruleset::parse(parts[1])
            .with_context(|| "extra sources: ruleset must be 2014 or 2024")?;
        providers.push(SourceProvider::new(parts[0], ruleset, parts[2])?);
    }
    dnd_companion_index::provider::validate_providers(&providers)?;
    Ok(providers)
}

fn non_empty_opt(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

fn parse_base_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("{ENV_PUBLIC_BASE_URL} must be a URL"))?;
    if url.path() != "/" {
        bail!("{ENV_PUBLIC_BASE_URL} must not contain a path (got {raw})");
    }
    Ok(url)
}

fn parse_http_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("invalid URL: {raw}"))?;
    if url.scheme() != "http" {
        bail!("only http:// endpoints are supported (got {raw})");
    }
    Ok(url)
}

fn parse_bool(raw: &str, key: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => bail!("{key} must be true or false (got {raw})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The homebrew seam (spec §12, ADR-007): extra `path|ruleset|tag`
    /// specs extend the provider list — one config entry, zero
    /// ingestion-code changes. Invalid specs fail fast at startup.
    #[test]
    fn extra_specs_extend_the_provider_list() {
        let providers = providers_from_specs(
            "/srv/5etools-2014",
            "/srv/5etools-2024",
            "/srv/homebrew|2024|homebrew-mine; /srv/morebrew|2014|morebrew",
        )
        .expect("valid specs");
        assert_eq!(providers.len(), 4);
        assert_eq!(providers[2].dir, PathBuf::from("/srv/homebrew"));
        assert_eq!(providers[2].ruleset, Ruleset::V2024);
        assert_eq!(providers[2].tag, "homebrew-mine");
        assert_eq!(providers[3].tag, "morebrew");
        // Empty extra = just the canonical two.
        let canonical = providers_from_specs("/a", "/b", "").expect("valid");
        assert_eq!(canonical.len(), 2);
    }

    #[test]
    fn extra_specs_reject_bad_shapes_rulesets_and_collisions() {
        // Wrong shape.
        assert!(providers_from_specs("/a", "/b", "/srv/hb|2024").is_err());
        // Bad ruleset.
        assert!(providers_from_specs("/a", "/b", "/srv/hb|1999|hb").is_err());
        // Bad tag charset.
        assert!(providers_from_specs("/a", "/b", "/srv/hb|2024|Bad Tag!").is_err());
        // Tag collision with the canonical providers (ADR-007: tags are
        // identity — a duplicate is rejected loudly, never silently
        // ambiguous).
        assert!(providers_from_specs("/a", "/b", "/srv/hb|2024|5etools-2014").is_err());
        // Tag collision between two extra providers.
        assert!(providers_from_specs("/a", "/b", "/srv/hb|2024|dup; /srv/other|2024|dup").is_err());
        // Duplicate directory for the same ruleset.
        assert!(providers_from_specs("/a", "/b", "/srv/hb|2024|hb; /srv/hb|2024|hb2").is_err());
    }
}
