//! DNS Processing Pipeline

use anyhow::Result;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use tracing::{debug, trace};

use crate::context::QueryContext;
use crate::QueryResult;
use dns_cache::{DnsCache, DnsCacheKey};
use dns_resolver::DnsResolver;
use filter_index::{FilterDecision, FilterEngine};
use policy_engine::{ClientPolicy, PolicyEngine};
use query_logger::QueryLogger;

/// DNS Processing Pipeline
pub struct Pipeline {
    filter_engine: Arc<FilterEngine>,
    cache: Arc<DnsCache>,
    resolver: Arc<DnsResolver>,
    #[allow(dead_code)]
    query_logger: Arc<QueryLogger>,
    #[allow(dead_code)]
    policy_engine: Arc<PolicyEngine>,
}

impl Pipeline {
    pub fn new(
        filter_engine: Arc<FilterEngine>,
        cache: Arc<DnsCache>,
        resolver: Arc<DnsResolver>,
        query_logger: Arc<QueryLogger>,
        policy_engine: Arc<PolicyEngine>,
    ) -> Self {
        Self {
            filter_engine,
            cache,
            resolver,
            query_logger,
            policy_engine,
        }
    }

    /// Run the full pipeline for a query
    pub async fn run(
        &self,
        request: Message,
        context: QueryContext,
        policy: ClientPolicy,
    ) -> Result<QueryResult> {
        trace!("Pipeline start for query ID {}", request.metadata.id);

        // Step 1: Apply filtering before any cache lookup. A cached answer
        // must never bypass the current policy or a freshly updated blocklist.
        if policy.filtering {
            if let Some(blocked_response) =
                self.apply_filtering(&request, &context, &policy).await?
            {
                debug!("Query blocked by filter: ID {}", request.metadata.id);
                return Ok(QueryResult::Blocked(blocked_response));
            }
        }

        // Step 2: Check cache using a policy-aware key.
        if policy.enable_cache {
            if let Some(cached_response) =
                self.check_cache(&request, &context, &policy).await?
            {
                // Cached answers still pass response policy checks (CNAMEs).
                if policy.filtering {
                    if let Some(blocked) = self
                        .post_resolution_filter(&cached_response, &context, &policy)
                        .await?
                    {
                        debug!(
                            "Cached response blocked by post-resolution filter: ID {}",
                            request.metadata.id
                        );
                        return Ok(QueryResult::Blocked(blocked));
                    }
                }
                trace!("Cache hit for query ID {}", request.metadata.id);
                return Ok(QueryResult::Cached(cached_response));
            }
        }

        // Step 3: Apply safe search rewrites
        if policy.safe_search {
            let _ = self.apply_safe_search(&request, &context).await?;
            // Safe search rewriting is not implemented; validation rejects
            // enabling it rather than silently doing nothing.
        }

        // Step 4: Apply parental control
        if policy.parental_control {
            if let Some(blocked) = self
                .apply_parental_control(&request, &context, &policy)
                .await?
            {
                debug!(
                    "Query blocked by parental control: ID {}",
                    request.metadata.id
                );
                return Ok(QueryResult::Blocked(blocked));
            }
        }

        // Step 5: Check blocked services
        if let Some(blocked) = self.check_blocked_services(&request, &policy).await? {
            debug!(
                "Query blocked by blocked service: ID {}",
                request.metadata.id
            );
            return Ok(QueryResult::Blocked(blocked));
        }

        // Step 6: Resolve via upstream
        let response = self.resolver.resolve(&request).await?;

        // Step 7: Post-resolution filtering (CNAME inspection, etc.)
        if policy.filtering {
            if let Some(blocked) = self
                .post_resolution_filter(&response, &context, &policy)
                .await?
            {
                debug!(
                    "Response blocked by post-resolution filter: ID {}",
                    request.metadata.id
                );
                return Ok(QueryResult::Blocked(blocked));
            }
        }

        // Step 8: Cache the response under the same policy-aware key.
        if policy.enable_cache && response.metadata.response_code == ResponseCode::NoError {
            self.cache_response(&request, &context, &policy, &response)
                .await?;
        }

        Ok(QueryResult::Resolved(response))
    }

    /// Check cache for existing response
    async fn check_cache(
        &self,
        request: &Message,
        context: &QueryContext,
        policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        let Some(key) = build_cache_key(request, context, policy) else {
            return Ok(None);
        };

        if let Some(entry) = self.cache.get(&key) {
            if !entry.is_expired(self.cache.ttl_policy()) {
                // Reconstruct response from cache
                let mut response =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                response.metadata.id = request.metadata.id;
                response.metadata.message_type = MessageType::Response;
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.metadata.response_code = ResponseCode::NoError;

                for q in request.queries.iter() {
                    response.add_query(q.clone());
                }

                for record in entry.records_with_ttl(self.cache.ttl_policy()) {
                    response.add_answer(record);
                }

                return Ok(Some(response));
            }
        }

        Ok(None)
    }

    /// Apply domain filtering
    async fn apply_filtering(
        &self,
        request: &Message,
        _context: &QueryContext,
        policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        for question in request.queries.iter() {
            let domain = question.name.to_string().trim_end_matches('.').to_string();

            // Explicit allow rules in the client policy take precedence over
            // blocklists, matching the documented exception behavior.
            if policy.is_explicitly_allowed(&domain) {
                continue;
            }

            // Policy-level blocked domains (exact or suffix match).
            if !policy.is_domain_allowed(&domain) {
                return Ok(Some(
                    self.build_blocked_response(request, ResponseCode::NXDomain),
                ));
            }

            match self.filter_engine.evaluate(&domain) {
                FilterDecision::Blocked | FilterDecision::Redirected(_) => {
                    // DNS-level redirect targets are not implemented in this
                    // release. Fail closed by blocking instead of allowing.
                    return Ok(Some(
                        self.build_blocked_response(request, ResponseCode::NXDomain),
                    ));
                }
                FilterDecision::Allowed => continue,
            }
        }

        Ok(None)
    }

    /// Apply safe search rewrites
    async fn apply_safe_search(
        &self,
        request: &Message,
        _context: &QueryContext,
    ) -> Result<Option<Message>> {
        // Check if query is for a search engine domain
        for question in request.queries.iter() {
            let domain = question.name.to_string().to_lowercase();

            // Google safe search
            if domain.contains("google.") && (domain.starts_with("www.") || domain == "google.com")
            {
                // Rewrite to forcesafesearch.google.com
                // This is a simplified implementation
            }

            // YouTube safe search
            if domain.contains("youtube.") {
                // Add safe search parameters
            }
        }

        Ok(None)
    }

    /// Apply parental control
    async fn apply_parental_control(
        &self,
        request: &Message,
        _context: &QueryContext,
        policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        for question in request.queries.iter() {
            let domain = question.name.to_string();

            // Check against parental control categories
            for _category in &policy.blocked_categories {
                // In a real implementation, this would check a category database
                if self.filter_engine.evaluate(&domain) == FilterDecision::Blocked {
                    return Ok(Some(
                        self.build_blocked_response(request, ResponseCode::NXDomain),
                    ));
                }
            }
        }

        Ok(None)
    }

    /// Check blocked services
    async fn check_blocked_services(
        &self,
        request: &Message,
        policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        for question in request.queries.iter() {
            let domain = question.name.to_string();

            for service in &policy.blocked_services {
                // Check if domain matches blocked service
                if domain == *service || domain.ends_with(service) {
                    return Ok(Some(
                        self.build_blocked_response(request, ResponseCode::NXDomain),
                    ));
                }
            }
        }

        Ok(None)
    }

    /// Post-resolution filtering (inspect CNAME targets, etc.)
    async fn post_resolution_filter(
        &self,
        response: &Message,
        _context: &QueryContext,
        _policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        // Check CNAME targets
        for answer in response.answers.iter() {
            if answer.record_type() == RecordType::CNAME {
                if let hickory_proto::rr::RData::CNAME(cname) = &answer.data {
                    let target = cname.to_string();
                    if self
                        .filter_engine
                        .evaluate(target.trim_end_matches('.'))
                        == FilterDecision::Blocked
                    {
                        return Ok(Some(self.build_blocked_response_from_response(
                            response,
                            ResponseCode::NXDomain,
                        )));
                    }
                }
            }
        }

        Ok(None)
    }

    /// Cache a successful response
    async fn cache_response(
        &self,
        request: &Message,
        context: &QueryContext,
        policy: &ClientPolicy,
        response: &Message,
    ) -> Result<()> {
        let Some(key) = build_cache_key(request, context, policy) else {
            return Ok(());
        };

        let records: Vec<_> = response.answers.to_vec();
        if records.is_empty() {
            return Ok(());
        }

        let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(3600);

        let entry = dns_cache::DnsCacheEntry::new(
            records, ttl, false, // dnssec_validated - DNSSEC is not implemented
            false, // is_negative
            None,
        );

        self.cache.insert(key, entry);

        Ok(())
    }

    /// Build a blocked response (NXDOMAIN)
    fn build_blocked_response(&self, request: &Message, rcode: ResponseCode) -> Message {
        let mut response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        response.metadata.id = request.metadata.id;
        response.metadata.message_type = MessageType::Response;
        response.metadata.response_code = rcode;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;

        for question in request.queries.iter() {
            response.add_query(question.clone());
        }

        // Add SOA for NXDOMAIN
        if rcode == ResponseCode::NXDomain {
            // Would add SOA record here in real implementation
        }

        response
    }

    /// Build blocked response from existing response
    fn build_blocked_response_from_response(
        &self,
        response: &Message,
        rcode: ResponseCode,
    ) -> Message {
        let mut blocked = Message::new(response.metadata.id, MessageType::Response, OpCode::Query);
        blocked.metadata.id = response.metadata.id;
        blocked.metadata.message_type = MessageType::Response;
        blocked.metadata.response_code = rcode;
        blocked.metadata.recursion_desired = response.metadata.recursion_desired;
        blocked.metadata.recursion_available = true;

        for question in response.queries.iter() {
            blocked.add_query(question.clone());
        }

        blocked
    }
}

/// Stable fingerprint of the client policy fields that affect resolution.
fn policy_fingerprint(policy: &ClientPolicy) -> String {
    let mut hasher = DefaultHasher::new();
    policy.use_global.hash(&mut hasher);
    policy.filtering.hash(&mut hasher);
    policy.parental_control.hash(&mut hasher);
    policy.safe_search.hash(&mut hasher);
    policy.enable_cache.hash(&mut hasher);

    for list in [
        &policy.blocked_services,
        &policy.allowed_domains,
        &policy.blocked_domains,
        &policy.upstream_servers,
        &policy.blocked_categories,
        &policy.allowed_categories,
    ] {
        let mut list = list.clone();
        list.sort();
        list.hash(&mut hasher);
    }

    policy.timezone.hash(&mut hasher);
    if let Some(schedule) = &policy.schedule {
        schedule.enabled.hash(&mut hasher);
        schedule.timezone.hash(&mut hasher);
        for rule in &schedule.rules {
            rule.days.hash(&mut hasher);
            rule.start.hash(&mut hasher);
            rule.end.hash(&mut hasher);
            format!("{:?}", rule.action).hash(&mut hasher);
        }
    }

    format!("{:016x}", hasher.finish())
}

/// Upstream view identifier for the policy (split-horizon safety).
fn upstream_view(policy: &ClientPolicy) -> String {
    if policy.upstream_servers.is_empty() {
        return "global".to_string();
    }

    let mut upstreams = policy.upstream_servers.clone();
    upstreams.sort();
    upstreams.join(",")
}

/// Build a cache key that includes every context which can change an answer.
fn build_cache_key(
    request: &Message,
    context: &QueryContext,
    policy: &ClientPolicy,
) -> Option<DnsCacheKey> {
    let question = request.queries.first()?;
    let dnssec_flags = u16::from(request.metadata.authentic_data)
        | (u16::from(request.metadata.checking_disabled) << 1);

    Some(DnsCacheKey::new(
        question.name.clone(),
        question.query_type,
        u16::from(question.query_class),
        upstream_view(policy),
        dnssec_flags,
        context.ecs.as_ref().map(|ecs| format!("{ecs:?}")),
        Some(policy_fingerprint(policy)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;

    fn request(name: &str) -> Message {
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        message.metadata.id = 1;
        message.add_query(Query::query(
            name.parse().expect("valid name"),
            RecordType::A,
        ));
        message
    }

    #[test]
    fn cache_key_differs_by_policy() {
        let request = request("example.com");
        let context = QueryContext::default();
        let base = ClientPolicy::default();
        let mut blocked = base.clone();
        blocked.blocked_domains.push("example.com".to_string());

        assert_ne!(
            build_cache_key(&request, &context, &base),
            build_cache_key(&request, &context, &blocked)
        );
    }

    #[test]
    fn cache_key_differs_by_upstream_set() {
        let request = request("example.com");
        let context = QueryContext::default();
        let base = ClientPolicy::default();
        let mut custom = base.clone();
        custom.upstream_servers.push("9.9.9.9:53".to_string());

        assert_ne!(
            build_cache_key(&request, &context, &base),
            build_cache_key(&request, &context, &custom)
        );
    }

    #[test]
    fn cache_key_is_stable_for_same_policy() {
        let context = QueryContext::default();
        let policy = ClientPolicy::default();

        assert_eq!(
            build_cache_key(&request("example.com"), &context, &policy),
            build_cache_key(&request("example.com"), &context, &policy)
        );
    }

    #[test]
    fn cache_key_ignores_query_id() {
        let context = QueryContext::default();
        let policy = ClientPolicy::default();
        let mut first = request("example.com");
        let mut second = request("example.com");
        first.metadata.id = 1;
        second.metadata.id = 4242;

        assert_eq!(
            build_cache_key(&first, &context, &policy),
            build_cache_key(&second, &context, &policy)
        );
    }

    #[test]
    fn cache_key_requires_a_question() {
        let message = Message::new(1, MessageType::Query, OpCode::Query);
        assert!(build_cache_key(&message, &QueryContext::default(), &ClientPolicy::default())
            .is_none());
    }
}

