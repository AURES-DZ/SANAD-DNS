//! Unified high-level filter lookup and atomic reload API.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use filter_parser::{normalize_domain, AdGuardParser, FilterParser, FilterRule};
use serde::Serialize;

use crate::{ReloadReport, SnapshotManager};

#[derive(Clone)]
pub struct FilterIndex {
    manager: Arc<SnapshotManager>,
    parser: AdGuardParser,
}

impl FilterIndex {
    pub fn new(lines: Vec<String>) -> Result<Self> {
        let index = Self::empty()?;
        index.reload(lines)?;
        Ok(index)
    }

    pub fn from_rules(rules: Vec<FilterRule>) -> Result<Self> {
        let index = Self::empty()?;
        index.reload_rules(rules)?;
        Ok(index)
    }

    pub fn empty() -> Result<Self> {
        Ok(Self {
            manager: Arc::new(SnapshotManager::new()?),
            parser: AdGuardParser,
        })
    }

    #[inline]
    pub fn snapshot(&self) -> Arc<crate::FilterSnapshot> {
        self.manager.current()
    }

    #[inline]
    pub fn is_blocked(&self, domain: &str) -> bool {
        self.manager.current().is_blocked(domain)
    }

    pub fn matching_rules(&self, domain: &str) -> Vec<usize> {
        self.manager.current().matching_rules(domain)
    }

    pub fn get_rule(&self, index: usize) -> Option<FilterRule> {
        self.manager.current().get_rule(index).cloned()
    }

    pub fn all_rules(&self) -> Arc<Vec<FilterRule>> {
        self.manager.current().rules.clone()
    }

    pub fn len(&self) -> usize {
        self.manager.current().len()
    }

    pub fn is_empty(&self) -> bool {
        self.manager.current().is_empty()
    }

    pub fn version(&self) -> u64 {
        self.manager.version()
    }

    pub fn reload<I, S>(&self, lines: I) -> Result<ReloadReport>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.manager.reload_from_lines(lines)
    }

    pub fn reload_rules(&self, rules: Vec<FilterRule>) -> Result<()> {
        self.manager.reload_from_rules(rules)
    }

    pub fn add_rule(&self, line: &str) -> Result<()> {
        let rule = self.parser.parse(line)?;
        let mut rules = self.all_rules().as_ref().clone();
        rules.push(rule);
        self.reload_rules(rules)
    }

    pub fn remove_rule(&self, pattern: &str) -> Result<bool> {
        let canonical = normalize_domain(pattern).unwrap_or_else(|_| pattern.to_ascii_lowercase());
        let mut rules = self.all_rules().as_ref().clone();
        let old_len = rules.len();
        rules.retain(|rule| rule.pattern != canonical);
        let removed = rules.len() != old_len;
        if removed {
            self.reload_rules(rules)?;
        }
        Ok(removed)
    }

    pub fn stats(&self) -> FilterStats {
        let snapshot = self.manager.current();
        FilterStats {
            total_rules: snapshot.len(),
            version: snapshot.version(),
            created_at: snapshot.created_at(),
            exact_domains: snapshot.fst.len(),
            suffix_rules: snapshot.trie.len(),
            compiled_matchers: snapshot.matcher.len(),
            fuse_keys: snapshot.fuse.len(),
            fuse_bytes: snapshot.fuse.memory_usage(),
            fuse_false_positive_rate: snapshot.fuse.false_positive_rate(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FilterStats {
    pub total_rules: usize,
    pub version: u64,
    #[serde(serialize_with = "serialize_system_time")]
    pub created_at: SystemTime,
    pub exact_domains: usize,
    pub suffix_rules: usize,
    pub compiled_matchers: usize,
    pub fuse_keys: usize,
    pub fuse_bytes: usize,
    pub fuse_false_positive_rate: f64,
}

fn serialize_system_time<S: serde::Serializer>(
    time: &SystemTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let millis = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    serializer.serialize_u64(millis)
}

#[derive(Default)]
pub struct FilterIndexBuilder {
    lines: Vec<String>,
    rules: Vec<FilterRule>,
}

impl FilterIndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_line(mut self, line: String) -> Self {
        self.lines.push(line);
        self
    }

    pub fn add_lines(mut self, lines: Vec<String>) -> Self {
        self.lines.extend(lines);
        self
    }

    pub fn add_rules(mut self, rules: Vec<FilterRule>) -> Self {
        self.rules.extend(rules);
        self
    }

    pub fn build(self) -> Result<FilterIndex> {
        let mut rules = self.rules;
        let parser = AdGuardParser;
        for line in self.lines {
            if let Some(rule) = parser.parse_line(&line)? {
                rules.push(rule);
            }
        }
        FilterIndex::from_rules(rules)
    }
}

pub struct FilterEngine {
    index: FilterIndex,
    default_action: FilterAction,
    log_decisions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterAction {
    Allow,
    Block,
    Redirect(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterDecision {
    Allowed,
    Blocked,
    Redirected(String),
}

impl FilterEngine {
    pub fn new(index: FilterIndex) -> Self {
        Self {
            index,
            default_action: FilterAction::Allow,
            log_decisions: false,
        }
    }

    pub fn with_default_action(mut self, action: FilterAction) -> Self {
        self.default_action = action;
        self
    }

    pub fn with_logging(mut self, enabled: bool) -> Self {
        self.log_decisions = enabled;
        self
    }

    pub fn evaluate(&self, domain: &str) -> FilterDecision {
        let matches = self.index.matching_rules(domain);
        let snapshot = self.index.snapshot();
        let decision = if matches.iter().any(|&index| snapshot.rules[index].allows()) {
            FilterDecision::Allowed
        } else if !matches.is_empty() {
            FilterDecision::Blocked
        } else {
            match &self.default_action {
                FilterAction::Allow => FilterDecision::Allowed,
                FilterAction::Block => FilterDecision::Blocked,
                FilterAction::Redirect(target) => FilterDecision::Redirected(target.clone()),
            }
        };
        if self.log_decisions {
            tracing::debug!(%domain, ?decision, "filter decision");
        }
        decision
    }

    pub fn evaluate_with_context(&self, domain: &str, _client_id: &str) -> FilterDecision {
        self.evaluate(domain)
    }

    pub fn stats(&self) -> FilterStats {
        self.index.stats()
    }

    /// Dynamically add a single filtering rule (used by MCP write tools).
    pub fn add_rule(&self, line: &str) -> Result<()> {
        self.index.add_rule(line)
    }

    /// Dynamically remove a single filtering rule by pattern (used by MCP write tools).
    pub fn remove_rule(&self, pattern: &str) -> Result<bool> {
        self.index.remove_rule(pattern)
    }

    /// Atomically replace the whole snapshot from AdGuard-style lines.
    /// The previous snapshot stays active if parsing or compilation fails.
    pub fn reload<I, S>(&self, lines: I) -> Result<ReloadReport>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.index.reload(lines)
    }

    /// Atomically replace the whole snapshot from parsed rules.
    pub fn reload_rules(&self, rules: Vec<FilterRule>) -> Result<()> {
        self.index.reload_rules(rules)
    }

    /// Borrow the underlying index.
    pub fn index(&self) -> &FilterIndex {
        &self.index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_index_handles_every_rule_class() {
        let index = FilterIndex::new(vec![
            "||example.com^".into(),
            "0.0.0.0 exact.test".into(),
            "||*.wild.test^".into(),
            "/^regex[0-9]+\\.test$/".into(),
            "@@||good.example.com^".into(),
        ])
        .unwrap();
        assert!(index.is_blocked("www.example.com"));
        assert!(index.is_blocked("exact.test"));
        assert!(!index.is_blocked("www.exact.test"));
        assert!(index.is_blocked("a.wild.test"));
        assert!(index.is_blocked("regex42.test"));
        assert!(!index.is_blocked("good.example.com"));
        assert!(!index.is_blocked("unrelated.test"));
    }

    #[test]
    fn add_remove_and_builder_work() {
        let index = FilterIndexBuilder::new()
            .add_line("||example.com^".into())
            .build()
            .unwrap();
        index.add_rule("||other.test^").unwrap();
        assert_eq!(index.len(), 2);
        assert!(index.remove_rule("example.com").unwrap());
        assert!(!index.is_blocked("www.example.com"));
        assert_eq!(index.version(), 3);
    }

    #[test]
    fn engine_honours_default_action() {
        let engine = FilterEngine::new(FilterIndex::empty().unwrap())
            .with_default_action(FilterAction::Redirect("127.0.0.1".into()));
        assert_eq!(
            engine.evaluate("unknown.test"),
            FilterDecision::Redirected("127.0.0.1".into())
        );
    }
}
