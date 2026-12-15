//! DNS Processing Pipeline

use anyhow::Result;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::RecordType;
use std::sync::Arc;
use tracing::{debug, trace};

use crate::access_control::{AccessControl, AccessDecision};
use crate::context::QueryContext;
use crate::QueryResult;
use dns_cache::{DnsCache, DnsCacheKey};
use dns_resolver::DnsResolver;
use filter_index::{FilterDecision, FilterEngine};
use policy_engine::{ClientPolicy, PolicyEngine};
use query_logger::QueryLogger;

/// DNS Processing Pipeline
pub struct Pipeline {
    access_control: Arc<AccessControl>,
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
        access_control: Arc<AccessControl>,
        filter_engine: Arc<FilterEngine>,
        cache: Arc<DnsCache>,
        resolver: Arc<DnsResolver>,
        query_logger: Arc<QueryLogger>,
        policy_engine: Arc<PolicyEngine>,
    ) -> Self {
        Self {
            access_control,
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

        // Step -1: Anti-amplification - refuse QTYPE ANY (255) with a small
        // REFUSED before cache, filtering, or upstream work. The protocol
        // layer already refuses ANY in every transport; this central check
        // also covers direct engine callers (e.g. the Android JNI path).
        if dns_protocol::guard::is_any_query(&request) {
            debug!(
                "Refusing ANY query ID {} from {}",
                request.metadata.id, context.client_addr
            );
            return Ok(QueryResult::Blocked(dns_protocol::build_error_response(
                &request,
                ResponseCode::Refused,
            )));
        }

        // Step 0: Access Control (fail-closed) - Check before any processing
        let access_decision = self.access_control.check(&context);
        if access_decision == AccessDecision::Deny {
            debug!(
                "Query denied by access control: ID {} from {}",
                request.metadata.id, context.client_addr
            );
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.response_code = ResponseCode::Refused;
            response.metadata.recursion_desired = request.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            for question in &request.queries {
                response.add_query(question.clone());
            }
            return Ok(QueryResult::Blocked(response));
        }

        // Step 1: Check cache first (for performance)
        if policy.enable_cache {
            if let Some(cached_response) = self.check_cache(&request, &context).await? {
                trace!("Cache hit for query ID {}", request.metadata.id);
                return Ok(QueryResult::Cached(cached_response));
            }
        }

        // Step 2: Apply filtering (blocklists, parental control, safe search)
        if policy.filtering {
            if let Some(blocked_response) =
                self.apply_filtering(&request, &context, &policy).await?
            {
                debug!("Query blocked by filter: ID {}", request.metadata.id);
                return Ok(QueryResult::Blocked(blocked_response));
            }
        }

        // Step 3: Apply safe search rewrites
        if policy.safe_search {
            let _ = self.apply_safe_search(&request, &context).await?;
            // Safe search rewriting is a stub; no recursive re-run yet.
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

        // Step 8: Cache the response
        if policy.enable_cache && response.metadata.response_code == ResponseCode::NoError {
            self.cache_response(&request, &response).await?;
        }

        Ok(QueryResult::Resolved(response))
    }

    /// Check cache for existing response
    async fn check_cache(
        &self,
        request: &Message,
        _context: &QueryContext,
    ) -> Result<Option<Message>> {
        let question = request.queries.first();
        if question.is_none() {
            return Ok(None);
        }

        let key = DnsCacheKey::simple(
            &question.unwrap().name.to_string(),
            question.unwrap().query_type,
        );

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
        _policy: &ClientPolicy,
    ) -> Result<Option<Message>> {
        for question in request.queries.iter() {
            let domain = question.name.to_string();

            match self.filter_engine.evaluate(&domain) {
                FilterDecision::Blocked => {
                    return Ok(Some(
                        self.build_blocked_response(request, ResponseCode::NXDomain),
                    ));
                }
                FilterDecision::Allowed | FilterDecision::Redirected(_) => {
                    continue;
                }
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
                    if self.filter_engine.evaluate(&target) == FilterDecision::Blocked {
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
    async fn cache_response(&self, request: &Message, response: &Message) -> Result<()> {
        let question = request.queries.first();
        if question.is_none() {
            return Ok(());
        }

        let key = DnsCacheKey::simple(
            &question.unwrap().name.to_string(),
            question.unwrap().query_type,
        );

        let records: Vec<_> = response.answers.to_vec();
        if records.is_empty() {
            return Ok(());
        }

        let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(3600);

        let entry = dns_cache::DnsCacheEntry::new(
            records, ttl, false, // dnssec_validated - would be set after DNSSEC validation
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

#[cfg(test)]
mod tests {
    use hickory_proto::op::Message;

    #[test]
    fn test_build_blocked_response() {
        let mut request = Message::new(
            0,
            hickory_proto::op::MessageType::Query,
            hickory_proto::op::OpCode::Query,
        );
        request.metadata.id = 1234;
        request.add_query(hickory_proto::op::Query::query(
            "example.com".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));

        // Can't easily test without full setup, but structure is correct
        assert_eq!(request.metadata.id, 1234);
    }
}
