//! Shared anti-amplification / overload guard for all DNS transports.
//!
//! Anti-amplification baseline (ROADMAP §11):
//! - QTYPE ANY (255) queries are refused with a small REFUSED response
//!   before the request handler (and thus any cache/upstream work) runs.
//! - Concurrently pending requests are capped per client subnet
//!   (IPv4 /24, IPv6 /64); excess requests get the same small REFUSED
//!   instead of queueing unbounded handler work.
//! - UDP responses are truncated to the requester's EDNS payload limit
//!   (see `udp_response_limit`), bounding response size per request.
//!
//! All five transports (UDP, TCP, DoH, DoT, DoQ) funnel through
//! `handle_guarded`, so the policy lives in exactly one place.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tracing::warn;

use crate::{build_error_response, DnsProtocol, DnsRequest, DnsResponse, RequestHandler};

/// Default per-subnet cap on concurrently pending requests.
///
/// Applied when no `dns.ratelimit` config is present, and as the serde
/// default for `maxPendingPerSubnet` when the field is absent from YAML.
/// A configured value of 0 disables the pending cap (unlimited).
pub const DEFAULT_MAX_PENDING_PER_SUBNET: usize = 256;

/// Minimum UDP response payload (RFC 6891: without EDNS the limit is 512).
const MIN_UDP_PAYLOAD: usize = 512;

/// Check whether a query message asks for QTYPE ANY (255) anywhere in its
/// question section. ANY is the classic DNS amplification vector (tiny
/// query, multi-record answer), so servers refuse it before any handling.
pub fn is_any_query(message: &Message) -> bool {
    message
        .queries
        .iter()
        .any(|q| q.query_type == RecordType::ANY)
}

/// Build the small REFUSED response used for ANY and over-limit requests:
/// header + question section only, no answer/authority/additional records.
pub fn refused_response(request: &Message, protocol: DnsProtocol) -> DnsResponse {
    DnsResponse {
        message: build_error_response(request, ResponseCode::Refused),
        protocol,
        elapsed: Duration::ZERO,
        from_cache: false,
        dnssec_validated: false,
    }
}

/// Subnet bucket key: IPv4 /24 (first three octets), IPv6 /64 (first
/// eight bytes). Clients behind the same NAT therefore share one budget,
/// while one noisy host cannot starve unrelated subnets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4([u8; 3]),
    V6([u8; 8]),
}

fn subnet_key(ip: IpAddr) -> SubnetKey {
    match ip {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            SubnetKey::V4([octets[0], octets[1], octets[2]])
        }
        IpAddr::V6(addr) => {
            let octets = addr.octets();
            let mut key = [0u8; 8];
            key.copy_from_slice(&octets[..8]);
            SubnetKey::V6(key)
        }
    }
}

/// Per-subnet counter of currently pending (in-flight) requests.
///
/// `max_per_subnet == 0` means unlimited (permits are then untracked).
/// Entries are removed when their count reaches zero, so the map stays
/// bounded by the set of subnets with genuinely in-flight requests.
pub struct PendingLimiter {
    max_per_subnet: usize,
    counts: Mutex<HashMap<SubnetKey, u32>>,
}

/// RAII permit for one pending request slot. Dropping it (normally at the
/// end of `handle_guarded`) releases the slot for its subnet.
pub struct PendingPermit {
    limiter: Option<Arc<PendingLimiter>>,
    key: SubnetKey,
}

impl PendingLimiter {
    pub fn new(max_per_subnet: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_subnet,
            counts: Mutex::new(HashMap::new()),
        })
    }

    /// Try to take one pending slot for `client_addr`'s subnet. Returns
    /// `None` when the subnet already has `max_per_subnet` requests in
    /// flight; the caller should refuse the request instead of queueing.
    pub fn try_acquire(self: &Arc<Self>, client_addr: SocketAddr) -> Option<PendingPermit> {
        let key = subnet_key(client_addr.ip());
        if self.max_per_subnet == 0 {
            return Some(PendingPermit { limiter: None, key });
        }
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = counts.entry(key).or_insert(0);
        if *count as usize >= self.max_per_subnet {
            return None;
        }
        *count += 1;
        Some(PendingPermit {
            limiter: Some(Arc::clone(self)),
            key,
        })
    }

    fn release(&self, key: SubnetKey) {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = counts.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&key);
            }
        }
    }

    /// Number of requests currently pending for `client_addr`'s subnet.
    /// Exposed for tests/metrics; 0 for an unlimited limiter.
    pub fn pending_for(&self, client_addr: SocketAddr) -> u32 {
        if self.max_per_subnet == 0 {
            return 0;
        }
        let key = subnet_key(client_addr.ip());
        let counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counts.get(&key).copied().unwrap_or(0)
    }
}

impl Drop for PendingPermit {
    fn drop(&mut self) {
        if let Some(limiter) = &self.limiter {
            limiter.release(self.key);
        }
    }
}

/// Single entry point every transport uses instead of calling the handler
/// directly: ANY queries and over-limit requests are refused here (small
/// REFUSED, handler never invoked); anything else takes a pending slot,
/// runs the handler while holding it, and releases it on return.
pub async fn handle_guarded(
    handler: &Arc<dyn RequestHandler>,
    limiter: &Arc<PendingLimiter>,
    request: DnsRequest,
) -> DnsResponse {
    if is_any_query(&request.message) {
        warn!(
            "Refusing ANY (QTYPE 255) query from {} over {:?}",
            request.client_addr, request.protocol
        );
        return refused_response(&request.message, request.protocol);
    }
    let Some(_permit) = limiter.try_acquire(request.client_addr) else {
        warn!(
            "Pending-request limit exceeded for client {} over {:?}, refusing",
            request.client_addr, request.protocol
        );
        return refused_response(&request.message, request.protocol);
    };
    handler.handle(request).await
}

/// Maximum UDP response size for a request: the EDNS-advertised payload
/// (minimum 512), capped at the server's packet size; 512 when the
/// request carries no EDNS. Bounds amplification per UDP request.
pub fn udp_response_limit(request: &Message, max_packet_size: usize) -> usize {
    let advertised = request
        .edns
        .as_ref()
        .map(|edns| edns.max_payload() as usize)
        .unwrap_or(MIN_UDP_PAYLOAD);
    advertised.clamp(MIN_UDP_PAYLOAD, max_packet_size.max(MIN_UDP_PAYLOAD))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, MessageType, OpCode, Query};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn query_message(id: u16, record_type: RecordType) -> Message {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query("example.com".parse().unwrap(), record_type));
        msg
    }

    fn request_for(message: Message, client_addr: SocketAddr) -> DnsRequest {
        DnsRequest {
            message,
            protocol: DnsProtocol::Udp,
            client_addr,
            local_addr: "127.0.0.1:53".parse().unwrap(),
            tls_verified: false,
            ecs: None,
        }
    }

    fn addr(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, 53000)
    }

    #[derive(Clone)]
    struct CountingHandler {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl RequestHandler for CountingHandler {
        async fn handle(&self, request: DnsRequest) -> DnsResponse {
            self.calls.fetch_add(1, Ordering::SeqCst);
            DnsResponse {
                message: build_error_response(&request.message, ResponseCode::NoError),
                protocol: request.protocol,
                elapsed: Duration::ZERO,
                from_cache: false,
                dnssec_validated: false,
            }
        }
    }

    #[test]
    fn test_is_any_query_detects_any_and_passes_other_types() {
        assert!(!is_any_query(&query_message(1, RecordType::A)));
        assert!(!is_any_query(&query_message(2, RecordType::AAAA)));
        assert!(is_any_query(&query_message(3, RecordType::ANY)));

        let mut mixed = query_message(4, RecordType::A);
        mixed.add_query(Query::query(
            "example.com".parse().unwrap(),
            RecordType::ANY,
        ));
        assert!(is_any_query(&mixed));
    }

    #[test]
    fn test_pending_limiter_enforces_per_subnet_limit_and_releases_on_drop() {
        let limiter = PendingLimiter::new(2);
        let host_a = addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let host_b = addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
        let other_subnet = addr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));

        let permit_a = limiter
            .try_acquire(host_a)
            .expect("first pending slot in subnet must be granted");
        let permit_b = limiter
            .try_acquire(host_b)
            .expect("same /24 shares the budget, second slot must pass");
        assert_eq!(limiter.pending_for(host_a), 2);

        assert!(
            limiter.try_acquire(host_a).is_none(),
            "third concurrent request in the same /24 must be refused"
        );
        assert!(
            limiter.try_acquire(other_subnet).is_some(),
            "a different /24 has its own budget and must pass"
        );

        drop(permit_a);
        assert_eq!(limiter.pending_for(host_a), 1);
        let permit_c = limiter
            .try_acquire(host_b)
            .expect("slot freed by drop must be reusable");
        drop(permit_b);
        drop(permit_c);
        assert_eq!(limiter.pending_for(host_a), 0);
    }

    #[test]
    fn test_pending_limiter_buckets_ipv6_by_slash64_and_zero_means_unlimited() {
        let limiter = PendingLimiter::new(1);
        let host_a = addr(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        let host_b = addr(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0xffff, 0, 0, 2,
        )));
        let other_64 = addr(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)));

        let _permit = limiter.try_acquire(host_a).unwrap();
        assert!(
            limiter.try_acquire(host_b).is_none(),
            "same /64 must share one pending budget"
        );
        assert!(
            limiter.try_acquire(other_64).is_some(),
            "a different /64 must have its own budget"
        );

        let unlimited = PendingLimiter::new(0);
        for _ in 0..8 {
            assert!(unlimited.try_acquire(host_a).is_some());
        }
        assert_eq!(unlimited.pending_for(host_a), 0);
    }

    #[tokio::test]
    async fn test_handle_guarded_refuses_any_without_calling_handler() {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn RequestHandler> = Arc::new(CountingHandler {
            calls: Arc::clone(&calls),
        });
        let limiter = PendingLimiter::new(256);
        let client = addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));

        let response = handle_guarded(
            &handler,
            &limiter,
            request_for(query_message(0xAAAA, RecordType::ANY), client),
        )
        .await;

        assert_eq!(
            response.message.metadata.response_code,
            ResponseCode::Refused
        );
        assert_eq!(response.message.metadata.id, 0xAAAA);
        assert!(response.message.answers.is_empty());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "ANY must be refused before the handler runs"
        );
    }

    #[tokio::test]
    async fn test_handle_guarded_refuses_over_pending_limit_then_passes_after_release() {
        let calls = Arc::new(AtomicUsize::new(0));
        let handler: Arc<dyn RequestHandler> = Arc::new(CountingHandler {
            calls: Arc::clone(&calls),
        });
        let limiter = PendingLimiter::new(1);
        let client = addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));

        // Normal traffic under the limit passes to the handler.
        let ok = handle_guarded(
            &handler,
            &limiter,
            request_for(query_message(1, RecordType::A), client),
        )
        .await;
        assert_eq!(ok.message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Hold the only slot: the next concurrent request is refused
        // explicitly and never reaches the handler.
        let held = limiter.try_acquire(client).expect("slot must be free");
        let refused = handle_guarded(
            &handler,
            &limiter,
            request_for(query_message(2, RecordType::A), client),
        )
        .await;
        assert_eq!(
            refused.message.metadata.response_code,
            ResponseCode::Refused
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // After release, normal traffic passes again.
        drop(held);
        let ok = handle_guarded(
            &handler,
            &limiter,
            request_for(query_message(3, RecordType::A), client),
        )
        .await;
        assert_eq!(ok.message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_udp_response_limit_uses_edns_advertised_payload_and_clamps() {
        // No EDNS: RFC 6891 default of 512.
        assert_eq!(
            udp_response_limit(&query_message(1, RecordType::A), 4096),
            512
        );

        let mut edns_msg = query_message(2, RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns_msg.set_edns(edns);
        assert_eq!(udp_response_limit(&edns_msg, 4096), 1232);

        // Advertised payload above the server cap is clamped to the cap.
        let mut huge = query_message(3, RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(65535);
        huge.set_edns(edns);
        assert_eq!(udp_response_limit(&huge, 4096), 4096);

        // Advertised payload below the RFC minimum is raised to 512.
        let mut tiny = query_message(4, RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(300);
        tiny.set_edns(edns);
        assert_eq!(udp_response_limit(&tiny, 4096), 512);
    }
}
