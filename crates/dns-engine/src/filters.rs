//! Loading and compiling blocklist/allowlist sources.
//!
//! Local files, HTTPS lists, and custom rules are all compiled into one
//! atomic filter snapshot. A failed update never replaces a working snapshot.

use anyhow::{bail, Context, Result};
use config_engine::{
    FilterAction, FilterListConfig, FilterListFormat, FilterRuleConfig, FilterRuleType, SanadConfig,
};
use filter_index::FilterIndex;
use filter_parser::normalize_domain;
use std::time::Duration;

/// Hard ceiling for a single downloaded/local list.
pub const MAX_LIST_BYTES: usize = 32 * 1024 * 1024;
/// Hard ceiling for the total number of lines across all sources.
pub const MAX_LIST_LINES: usize = 2_000_000;
/// Network timeout for list downloads.
pub const LIST_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Load every enabled source and compile one immutable filter index.
pub async fn load_filter_index(config: &SanadConfig) -> Result<FilterIndex> {
    let lines = load_filter_lines(config).await?;
    FilterIndex::new(lines).context("failed to compile filter rules")
}

/// Collect all rules as AdGuard-style lines, enforcing size limits.
pub async fn load_filter_lines(config: &SanadConfig) -> Result<Vec<String>> {
    let mut lines = Vec::new();

    for list in config.filtering.filter_lists.iter().filter(|l| l.enabled) {
        let text = read_source(list).await?;
        lines.extend(convert_list(&list.format, &text, &list.name)?);
    }

    for list in config.filtering.allow_lists.iter().filter(|l| l.enabled) {
        let text = read_source(list).await?;
        for line in convert_list(&list.format, &text, &list.name)? {
            if line.starts_with("@@") {
                lines.push(line);
            } else {
                lines.push(format!("@@{line}"));
            }
        }
    }

    for rule in &config.filtering.custom_rules {
        lines.push(custom_rule_line(rule)?);
    }

    if lines.len() > MAX_LIST_LINES {
        bail!(
            "filter configuration has {} lines, above the {} line limit",
            lines.len(),
            MAX_LIST_LINES
        );
    }

    Ok(lines)
}

async fn read_source(list: &FilterListConfig) -> Result<String> {
    if let Some(path) = &list.path {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("failed to read filter list '{}' at {path}", list.name))?;
        check_size(bytes.len(), &list.name)?;
        String::from_utf8(bytes)
            .with_context(|| format!("filter list '{}' is not valid UTF-8", list.name))
    } else if let Some(url) = &list.url {
        download_list(url).await
    } else {
        bail!("filter list '{}' has neither a path nor a url", list.name);
    }
}

fn check_size(len: usize, name: &str) -> Result<()> {
    if len > MAX_LIST_BYTES {
        bail!(
            "filter list '{}' is {} bytes, above the {} byte limit",
            name,
            len,
            MAX_LIST_BYTES
        );
    }
    Ok(())
}

async fn download_list(url: &str) -> Result<String> {
    if !url.starts_with("https://") {
        bail!("filter list '{}' must use https://", url);
    }

    let client = reqwest::Client::builder()
        .timeout(LIST_DOWNLOAD_TIMEOUT)
        .build()
        .context("failed to build HTTPS client")?;

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to download filter list '{url}'"))?
        .error_for_status()
        .with_context(|| format!("filter list '{url}' returned an error status"))?;

    if let Some(length) = response.content_length() {
        check_size(length as usize, url)?;
    }

    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("failed to read filter list '{url}'"))?;
    check_size(bytes.len(), url)?;

    String::from_utf8(bytes.to_vec())
        .with_context(|| format!("filter list '{url}' is not valid UTF-8"))
}

fn convert_list(format: &FilterListFormat, text: &str, name: &str) -> Result<Vec<String>> {
    let mut lines = Vec::new();

    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_LIST_LINES {
            bail!(
                "filter list '{}' exceeds the {} line limit",
                name,
                MAX_LIST_LINES
            );
        }

        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }

        match format {
            FilterListFormat::AdGuard => lines.push(line.to_string()),
            FilterListFormat::Hosts => {
                let mut parts = line.split_whitespace();
                let address = parts.next();
                let domain = parts.next();
                if address
                    .map(|address| address.parse::<std::net::IpAddr>().is_ok())
                    .unwrap_or(false)
                {
                    if let Some(domain) = domain {
                        if let Ok(domain) = normalize_domain(domain) {
                            lines.push(format!("||{domain}^"));
                        }
                    }
                }
            }
            FilterListFormat::Domain => {
                if let Ok(domain) = normalize_domain(line) {
                    lines.push(format!("||{domain}^"));
                }
            }
            FilterListFormat::Regex => {
                if line.starts_with('/') && line.ends_with('/') {
                    lines.push(line.to_string());
                } else {
                    lines.push(format!("/{line}/"));
                }
            }
        }
    }

    Ok(lines)
}

pub(crate) fn custom_rule_line(rule: &FilterRuleConfig) -> Result<String> {
    if matches!(rule.action, FilterAction::Redirect) {
        bail!(
            "redirect rule '{}' is not supported in this release",
            rule.pattern
        );
    }

    let allow = matches!(rule.action, FilterAction::Allow);
    let body = match rule.rule_type {
        FilterRuleType::Domain | FilterRuleType::Hosts => {
            let domain = normalize_domain(&rule.pattern)
                .with_context(|| format!("invalid domain in custom rule '{}'", rule.pattern))?;
            format!("||{domain}^")
        }
        FilterRuleType::Regex => {
            if rule.pattern.starts_with('/') && rule.pattern.ends_with('/') {
                rule.pattern.clone()
            } else {
                format!("/{}/", rule.pattern)
            }
        }
        FilterRuleType::Wildcard | FilterRuleType::Url => rule.pattern.clone(),
        FilterRuleType::Cosmetic => {
            bail!(
                "cosmetic rule '{}' cannot be used for DNS filtering",
                rule.pattern
            )
        }
    };

    Ok(if allow { format!("@@{body}") } else { body })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(rule_type: FilterRuleType, pattern: &str, action: FilterAction) -> FilterRuleConfig {
        FilterRuleConfig {
            rule_type,
            pattern: pattern.to_string(),
            action,
            comment: None,
        }
    }

    #[test]
    fn custom_block_domain_uses_adguard_syntax() {
        let line = custom_rule_line(&rule(
            FilterRuleType::Domain,
            "Example.COM",
            FilterAction::Block,
        ))
        .expect("rule");
        assert_eq!(line, "||example.com^");
    }

    #[test]
    fn custom_allow_domain_is_an_exception() {
        let line = custom_rule_line(&rule(
            FilterRuleType::Domain,
            "good.example.com",
            FilterAction::Allow,
        ))
        .expect("rule");
        assert_eq!(line, "@@||good.example.com^");
    }

    #[test]
    fn redirect_rule_is_rejected() {
        assert!(custom_rule_line(&rule(
            FilterRuleType::Domain,
            "example.com",
            FilterAction::Redirect,
        ))
        .is_err());
    }

    #[test]
    fn hosts_lines_are_converted() {
        let lines = convert_list(
            &FilterListFormat::Hosts,
            "# comment\n0.0.0.0 ads.example\n127.0.0.1 tracker.example\nnot-an-ip ignored.example\n",
            "hosts",
        )
        .expect("convert");
        assert_eq!(lines, vec!["||ads.example^", "||tracker.example^"]);
    }

    #[test]
    fn domain_lines_are_converted() {
        let lines = convert_list(
            &FilterListFormat::Domain,
            "! comment\nads.example\n\n",
            "domains",
        )
        .expect("convert");
        assert_eq!(lines, vec!["||ads.example^"]);
    }

    #[test]
    fn regex_lines_keep_their_delimiters() {
        let lines = convert_list(&FilterListFormat::Regex, "/^ads[0-9]+\\.example$/", "regex")
            .expect("convert");
        assert_eq!(lines, vec!["/^ads[0-9]+\\.example$/"]);
    }
}
