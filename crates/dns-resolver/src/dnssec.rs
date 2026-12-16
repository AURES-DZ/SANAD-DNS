//! DNSSEC validation.
//!
//! Real RRSIG cryptographic verification is performed with hickory-proto's
//! `Verifier` (the `dnssec-ring` feature is enabled for `hickory-proto` in
//! this crate's `Cargo.toml`). The checks applied before the cryptographic
//! verification mirror RFC 4035 section 5.3.1 as implemented by
//! hickory-net 0.26.4 (`verify_rrset_with_dnskey` / `RrsigValidity::check`).
//!
//! Validation is fail-closed: when DNSSEC is enabled, a response is only
//! accepted if every answer RRset carries an RRSIG that (a) passes the
//! RFC 4035 checks, (b) is within its validity window, (c) verifies
//! cryptographically against a DNSKEY present in the response whose owner
//! name is the RRSIG signer, and (d) that DNSKEY matches a configured
//! trust anchor (DS digest via `DS::covers`). Missing RRSIG/DNSKEY
//! material, a forged signature, an expired signature, or the absence of
//! any configured trust anchor are all hard errors, never a silent `Ok`.
//!
//! Scope limitation: building a full chain of trust by issuing DS/DNSKEY
//! sub-queries is provided by hickory-net's `DnssecDnsHandle` wrapping a
//! `DnsHandle`. This resolver's upstream path is the custom `dns-protocol`
//! upstream pool, not a hickory-net `DnsHandle`, so chain building cannot
//! be wired without replacing the transport path. NSEC/NSEC3 coverage
//! proofs likewise live in hickory-net's private `verify_nsec`; negative
//! responses here require the proof RRset to be present and
//! cryptographically verified as above. Neither limitation is hidden:
//! unverifiable material is rejected.

use anyhow::{anyhow, Result};
use hickory_proto::dnssec::rdata::{DNSSECRData, DS};
use hickory_proto::dnssec::{Algorithm, DigestType, Verifier};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType, SerialNumber};
use tracing::debug;

use crate::resolver::{DnssecConfig, TrustAnchor};

/// DNSSEC Validator
pub struct DnssecValidator {
    trust_anchors: Vec<TrustAnchor>,
    enabled: bool,
}

impl DnssecValidator {
    pub fn new(config: DnssecConfig) -> Self {
        Self {
            trust_anchors: config.root_keys.clone(),
            enabled: config.enabled && config.validate,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Validate DNSSEC for a response.
    ///
    /// When DNSSEC is disabled this is a no-op and the response passes
    /// exactly as before. When enabled, validation is fail-closed (see
    /// the module documentation): any RRset that cannot be verified
    /// against a trust-anchored DNSKEY rejects the whole response.
    pub fn validate(&self, response: &Message) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }

        // Fail-closed: without a configured trust anchor there is no key
        // material whose trust is established independently of the
        // potentially hostile upstream response, so no response can be
        // accepted as DNSSEC-validated.
        if self.trust_anchors.is_empty() {
            return Err(anyhow!(
                "DNSSEC validation is enabled but no trust anchor is configured; \
                 refusing to accept unverified response (fail-closed)"
            ));
        }

        let all: Vec<&Record> = response
            .answers
            .iter()
            .chain(response.authorities.iter())
            .chain(response.additionals.iter())
            .collect();

        if response.answers.is_empty() {
            return self.validate_negative_response(response, &all);
        }

        let answer_refs: Vec<&Record> = response.answers.iter().collect();
        for group in group_rrsets(&answer_refs) {
            self.verify_rrset(&all, &group)?;
        }

        Ok(())
    }

    /// Validate a negative response (NXDOMAIN / NODATA): the NSEC/NSEC3
    /// proof RRsets in the authority section must be present and must
    /// verify cryptographically against a trust-anchored DNSKEY.
    fn validate_negative_response(&self, response: &Message, all: &[&Record]) -> Result<()> {
        let code = response.metadata.response_code;
        if code != ResponseCode::NXDomain && code != ResponseCode::NoError {
            return Err(anyhow!(
                "DNSSEC validation failed: empty response with code {code:?} \
                 carries no verifiable proof (fail-closed)"
            ));
        }

        let proof_records: Vec<&Record> = response
            .authorities
            .iter()
            .filter(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3))
            .collect();
        if proof_records.is_empty() {
            return Err(anyhow!(
                "DNSSEC validation failed: negative response missing \
                 NSEC/NSEC3 proof (fail-closed)"
            ));
        }

        for group in group_rrsets(&proof_records) {
            self.verify_rrset(all, &group)?;
        }

        Ok(())
    }

    /// Verify one RRset: find a covering RRSIG and a matching DNSKEY in
    /// `all`, require the DNSKEY to match a configured trust anchor, and
    /// cryptographically verify the RRSIG over the whole RRset.
    fn verify_rrset(&self, all: &[&Record], rrset: &[&Record]) -> Result<()> {
        let Some(first) = rrset.first() else {
            return Err(anyhow!("DNSSEC validation failed: empty RRset"));
        };

        let rrsig_candidates: Vec<&Record> = all
            .iter()
            .filter(|r| {
                r.record_type() == RecordType::RRSIG
                    && r.name == first.name
                    && matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) if rrsig.input().type_covered == first.record_type())
            })
            .copied()
            .collect();
        if rrsig_candidates.is_empty() {
            return Err(anyhow!(
                "DNSSEC validation failed: no RRSIG covering RRset {} {:?} (fail-closed)",
                first.name,
                first.record_type()
            ));
        }

        let mut last_error: Option<anyhow::Error> = None;
        for rrsig in &rrsig_candidates {
            let signer_name = match &rrsig.data {
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig_data)) => {
                    rrsig_data.input().signer_name.clone()
                }
                _ => continue,
            };

            let dnskey_candidates: Vec<&Record> = all
                .iter()
                .filter(|r| r.record_type() == RecordType::DNSKEY && r.name == signer_name)
                .copied()
                .collect();
            if dnskey_candidates.is_empty() {
                last_error = Some(anyhow!("no DNSKEY present for signer {signer_name}"));
                continue;
            }

            for dnskey in dnskey_candidates {
                if !self.dnskey_matches_trust_anchor(dnskey) {
                    last_error = Some(anyhow!(
                        "DNSKEY {} for signer {signer_name} does not match any \
                         configured trust anchor",
                        dnskey.name
                    ));
                    continue;
                }

                match verify_rrset_crypto(rrset, rrsig, dnskey) {
                    Ok(()) => {
                        debug!(
                            "DNSSEC validation succeeded for {} {:?}",
                            first.name,
                            first.record_type()
                        );
                        return Ok(());
                    }
                    Err(err) => last_error = Some(err),
                }
            }
        }

        Err(anyhow!(
            "DNSSEC validation failed for RRset {} {:?}: {} (fail-closed)",
            first.name,
            first.record_type(),
            last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no verifiable RRSIG/DNSKEY pair".to_string())
        ))
    }

    /// Check a DNSKEY record against the configured trust anchors: the
    /// anchor name, algorithm and key tag must match the DNSKEY, and the
    /// anchor DS digest must cover the DNSKEY (`DS::covers`).
    fn dnskey_matches_trust_anchor(&self, dnskey_record: &Record) -> bool {
        let dnskey_data = match &dnskey_record.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)) => dnskey,
            _ => return false,
        };
        let key_tag = match dnskey_data.calculate_key_tag() {
            Ok(tag) => tag,
            Err(_) => return false,
        };

        self.trust_anchors.iter().any(|anchor| {
            if anchor.key_tag != key_tag {
                return false;
            }
            let anchor_fqdn = if anchor.name.ends_with('.') {
                anchor.name.clone()
            } else {
                format!("{}.", anchor.name)
            };
            let Ok(anchor_name) = Name::parse(&anchor_fqdn, None) else {
                return false;
            };
            if anchor_name != dnskey_record.name {
                return false;
            }
            let algorithm = Algorithm::from_u8(anchor.algorithm);
            if algorithm != dnskey_data.algorithm() {
                return false;
            }
            let ds = DS::new(
                anchor.key_tag,
                algorithm,
                DigestType::from(anchor.digest_type),
                anchor.digest.clone(),
            );
            ds.covers(&dnskey_record.name, dnskey_data).unwrap_or(false)
        })
    }

    /// Add a trust anchor
    pub fn add_trust_anchor(&mut self, anchor: TrustAnchor) {
        self.trust_anchors.push(anchor);
    }

    /// Get trust anchors
    pub fn trust_anchors(&self) -> &[TrustAnchor] {
        &self.trust_anchors
    }
}

/// Group records into RRsets keyed by (owner name, record type),
/// preserving first-appearance order.
fn group_rrsets<'a>(records: &[&'a Record]) -> Vec<Vec<&'a Record>> {
    let mut groups: Vec<Vec<&'a Record>> = Vec::new();
    for record in records {
        if let Some(group) = groups
            .iter_mut()
            .find(|g| g[0].name == record.name && g[0].record_type() == record.record_type())
        {
            group.push(record);
        } else {
            groups.push(vec![record]);
        }
    }
    groups
}

fn current_unix_time() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// Cryptographically verify `rrsig` over `records` (one RRset) using
/// `dnskey`, applying the RFC 4035 section 5.3.1 checks mirrored from
/// hickory-net 0.26.4 before calling the `Verifier`:
/// owner/class match, signer is a zone of the owner, type covered,
/// label count, signer name / algorithm / key tag match the DNSKEY,
/// the DNSKEY is a non-revoked zone key, and the current time is within
/// the RRSIG validity window (serial-number arithmetic, RFC 1982).
fn verify_rrset_crypto(records: &[&Record], rrsig: &Record, dnskey: &Record) -> Result<()> {
    let Some(record) = records.first() else {
        return Err(anyhow!("DNSSEC verification failed: empty RRset"));
    };
    let rrsig_data = match &rrsig.data {
        RData::DNSSEC(DNSSECRData::RRSIG(data)) => data,
        _ => {
            return Err(anyhow!(
                "DNSSEC verification failed: RRSIG record does not contain RRSIG RDATA"
            ))
        }
    };
    let dnskey_data = match &dnskey.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(data)) => data,
        _ => {
            return Err(anyhow!(
                "DNSSEC verification failed: DNSKEY record does not contain DNSKEY RDATA"
            ))
        }
    };
    let input = rrsig_data.input();

    if rrsig.name != record.name || rrsig.dns_class != record.dns_class {
        return Err(anyhow!(
            "DNSSEC verification failed: RRSIG owner/class does not match RRset owner/class"
        ));
    }
    if input.type_covered != record.record_type() {
        return Err(anyhow!(
            "DNSSEC verification failed: RRSIG type covered {:?} does not match RRset type {:?}",
            input.type_covered,
            record.record_type()
        ));
    }
    if !input.signer_name.zone_of(&record.name) {
        return Err(anyhow!(
            "DNSSEC verification failed: signer {} is not a zone of RRset owner {}",
            input.signer_name,
            record.name
        ));
    }
    if record.name.num_labels() < input.num_labels {
        return Err(anyhow!(
            "DNSSEC verification failed: RRSIG labels {} exceeds RRset owner labels {}",
            input.num_labels,
            record.name.num_labels()
        ));
    }
    if dnskey.name != input.signer_name {
        return Err(anyhow!(
            "DNSSEC verification failed: DNSKEY owner {} does not match RRSIG signer {}",
            dnskey.name,
            input.signer_name
        ));
    }
    if dnskey_data.algorithm() != input.algorithm {
        return Err(anyhow!(
            "DNSSEC verification failed: DNSKEY algorithm {:?} does not match RRSIG algorithm {:?}",
            dnskey_data.algorithm(),
            input.algorithm
        ));
    }
    let key_tag = dnskey_data
        .calculate_key_tag()
        .map_err(|e| anyhow!("DNSSEC verification failed: computing DNSKEY key tag: {e}"))?;
    if input.key_tag != key_tag {
        return Err(anyhow!(
            "DNSSEC verification failed: RRSIG key tag {} does not match DNSKEY key tag {}",
            input.key_tag,
            key_tag
        ));
    }
    if !dnskey_data.zone_key() {
        return Err(anyhow!(
            "DNSSEC verification failed: DNSKEY {} does not have the zone-key flag set",
            dnskey.name
        ));
    }
    if dnskey_data.revoke() {
        return Err(anyhow!(
            "DNSSEC verification failed: DNSKEY {} is revoked",
            dnskey.name
        ));
    }

    let now = SerialNumber::new(current_unix_time());
    if !(input.sig_inception <= now && now <= input.sig_expiration) {
        return Err(anyhow!(
            "DNSSEC verification failed: RRSIG outside validity window \
             (inception {:?}, expiration {:?})",
            input.sig_inception,
            input.sig_expiration
        ));
    }

    dnskey_data
        .verify_rrsig(
            &record.name,
            record.dns_class,
            rrsig_data,
            records.iter().copied(),
        )
        .map_err(|e| anyhow!("DNSSEC verification failed: signature does not verify: {e}"))?;

    Ok(())
}

/// Validate a single record with its RRSIG against `dnskey`.
///
/// Returns `Ok(true)` only after the RRSIG has genuinely been verified
/// cryptographically (see `verify_rrset_crypto`); every failure mode —
/// wrong record types, RFC 4035 mismatches, expired signatures, forged
/// signatures — is an `Err`. This function judges the signature against
/// the supplied DNSKEY; trust in that DNSKEY is the caller's concern
/// (`DnssecValidator::validate` additionally requires a trust-anchor
/// match before accepting a response).
pub fn validate_record_rrsig(record: &Record, rrsig: &Record, dnskey: &Record) -> Result<bool> {
    verify_rrset_crypto(&[record], rrsig, dnskey)?;
    Ok(true)
}

/// Extract DNSKEY records from message
pub fn extract_dnskeys(message: &Message) -> Vec<Record> {
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .cloned()
        .collect()
}

/// Extract RRSIG records from message
pub fn extract_rrsigs(message: &Message) -> Vec<Record> {
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
        .filter(|r| r.record_type() == RecordType::RRSIG)
        .cloned()
        .collect()
}

/// Extract DS records from message
pub fn extract_ds(message: &Message) -> Vec<Record> {
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
        .filter(|r| r.record_type() == RecordType::DS)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::crypto::EcdsaSigningKey;
    use hickory_proto::dnssec::rdata::{SigInput, DNSKEY, RRSIG};
    use hickory_proto::dnssec::{DnssecSigner, SigningKey, TBS};
    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{DNSClass, Name, RecordSet, SerialNumber};
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct SignedFixture {
        answer: Record,
        rrsig: Record,
        dnskey: Record,
        dnskey_rdata: DNSKEY,
        origin: Name,
    }

    fn build_signed_fixture(expired: bool) -> SignedFixture {
        let origin = Name::parse("example.com.", None).unwrap();
        let algorithm = Algorithm::ECDSAP256SHA256;
        let pkcs8 = EcdsaSigningKey::generate_pkcs8(algorithm).unwrap();
        let key = EcdsaSigningKey::from_pkcs8(&pkcs8, algorithm).unwrap();
        let pub_key = key.to_public_key().unwrap();
        let dnskey_rdata = DNSKEY::from_key(&pub_key);
        let signer = DnssecSigner::new(
            dnskey_rdata.clone(),
            Box::new(key),
            origin.clone(),
            Duration::from_secs(3600),
        );

        let answer = Record::from_rdata(
            origin.clone(),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        );

        let mut rrset = RecordSet::with_ttl(origin.clone(), RecordType::A, 300);
        rrset.set_records(vec![answer.clone()]);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let (inception, expiration) = if expired {
            (now.saturating_sub(7200), now.saturating_sub(3600))
        } else {
            (now.saturating_sub(3600), now.saturating_add(3600))
        };
        let input = SigInput {
            type_covered: RecordType::A,
            algorithm,
            num_labels: origin.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber::new(expiration),
            sig_inception: SerialNumber::new(inception),
            key_tag: signer.calculate_key_tag().unwrap(),
            signer_name: origin.clone(),
        };
        let tbs = TBS::from_input(
            &origin,
            DNSClass::IN,
            &input,
            rrset.records_without_rrsigs(),
        )
        .unwrap();
        let sig = signer.sign(&tbs).unwrap();

        let rrsig = Record::from_rdata(
            origin.clone(),
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
        );
        let dnskey = Record::from_rdata(
            origin.clone(),
            300,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey_rdata.clone())),
        );

        SignedFixture {
            answer,
            rrsig,
            dnskey,
            dnskey_rdata,
            origin,
        }
    }

    fn fixture_trust_anchor(fixture: &SignedFixture) -> TrustAnchor {
        TrustAnchor {
            name: fixture.origin.to_string(),
            key_tag: fixture.dnskey_rdata.calculate_key_tag().unwrap(),
            algorithm: 13,
            digest_type: 2,
            digest: fixture
                .dnskey_rdata
                .to_digest(&fixture.origin, DigestType::SHA256)
                .unwrap()
                .as_ref()
                .to_vec(),
        }
    }

    fn enabled_validator(trust_anchors: Vec<TrustAnchor>) -> DnssecValidator {
        let anchor_names = trust_anchors.iter().map(|a| a.name.clone()).collect();
        DnssecValidator::new(DnssecConfig {
            enabled: true,
            validate: true,
            strict: true,
            trust_anchors: anchor_names,
            root_keys: trust_anchors,
        })
    }

    fn signed_message(fixture: &SignedFixture, answer: Record) -> Message {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_answer(answer);
        msg.add_additional(fixture.rrsig.clone());
        msg.add_additional(fixture.dnskey.clone());
        msg
    }

    fn tampered_answer(fixture: &SignedFixture) -> Record {
        Record::from_rdata(
            fixture.origin.clone(),
            300,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
        )
    }

    #[test]
    fn test_dnssec_validator_disabled() {
        let config = DnssecConfig {
            enabled: false,
            validate: false,
            strict: false,
            trust_anchors: Vec::new(),
            root_keys: Vec::new(),
        };

        let validator = DnssecValidator::new(config);
        assert!(!validator.is_enabled());
    }

    #[test]
    fn test_dnssec_validator_enabled() {
        let config = DnssecConfig {
            enabled: true,
            validate: true,
            strict: false,
            trust_anchors: Vec::new(),
            root_keys: Vec::new(),
        };

        let validator = DnssecValidator::new(config);
        assert!(validator.is_enabled());
    }

    #[test]
    fn test_extract_dnskeys() {
        let msg = Message::new(0, MessageType::Query, OpCode::Query);
        let keys = extract_dnskeys(&msg);
        assert!(keys.is_empty());
    }

    #[test]
    fn test_extract_rrsigs() {
        let msg = Message::new(0, MessageType::Query, OpCode::Query);
        let rrsigs = extract_rrsigs(&msg);
        assert!(rrsigs.is_empty());
    }

    #[test]
    fn test_validate_record_rrsig_genuine_signature_accepted() {
        let fixture = build_signed_fixture(false);
        let result =
            validate_record_rrsig(&fixture.answer, &fixture.rrsig, &fixture.dnskey).unwrap();
        assert!(result);
    }

    #[test]
    fn test_validate_record_rrsig_forged_signature_rejected() {
        let fixture = build_signed_fixture(false);
        let forged = tampered_answer(&fixture);
        let result = validate_record_rrsig(&forged, &fixture.rrsig, &fixture.dnskey);
        assert!(
            result.is_err(),
            "forged record must be rejected: {result:?}"
        );
    }

    #[test]
    fn test_validate_record_rrsig_expired_signature_rejected() {
        let fixture = build_signed_fixture(true);
        let result = validate_record_rrsig(&fixture.answer, &fixture.rrsig, &fixture.dnskey);
        assert!(
            result.is_err(),
            "expired RRSIG must be rejected: {result:?}"
        );
    }

    #[test]
    fn test_validate_record_rrsig_incomplete_input_rejected() {
        let fixture = build_signed_fixture(false);
        // Not an RRSIG record at all.
        let result = validate_record_rrsig(&fixture.answer, &fixture.dnskey, &fixture.dnskey);
        assert!(result.is_err(), "non-RRSIG input must be rejected");
        // Not a DNSKEY record at all.
        let result = validate_record_rrsig(&fixture.answer, &fixture.rrsig, &fixture.answer);
        assert!(result.is_err(), "non-DNSKEY input must be rejected");
    }

    #[test]
    fn test_validate_disabled_passes_unsigned_response() {
        let validator = DnssecValidator::new(DnssecConfig {
            enabled: false,
            validate: false,
            strict: false,
            trust_anchors: Vec::new(),
            root_keys: Vec::new(),
        });

        let origin = Name::parse("example.com.", None).unwrap();
        let answer = Record::from_rdata(origin, 300, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))));
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_answer(answer);

        assert!(validator.validate(&msg).is_ok());
    }

    #[test]
    fn test_validate_enabled_without_trust_anchor_fails_closed() {
        let fixture = build_signed_fixture(false);
        let validator = enabled_validator(Vec::new());
        let msg = signed_message(&fixture, fixture.answer.clone());

        let err = validator.validate(&msg).unwrap_err();
        assert!(
            err.to_string().contains("no trust anchor"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_validate_enabled_accepts_genuine_signed_response() {
        let fixture = build_signed_fixture(false);
        let validator = enabled_validator(vec![fixture_trust_anchor(&fixture)]);
        let msg = signed_message(&fixture, fixture.answer.clone());

        assert!(validator.validate(&msg).is_ok());
    }

    #[test]
    fn test_validate_enabled_rejects_forged_signature() {
        let fixture = build_signed_fixture(false);
        let validator = enabled_validator(vec![fixture_trust_anchor(&fixture)]);
        let msg = signed_message(&fixture, tampered_answer(&fixture));

        assert!(
            validator.validate(&msg).is_err(),
            "forged signature must be rejected"
        );
    }

    #[test]
    fn test_validate_enabled_rejects_unsigned_response() {
        let fixture = build_signed_fixture(false);
        let validator = enabled_validator(vec![fixture_trust_anchor(&fixture)]);

        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.add_answer(fixture.answer.clone());

        assert!(
            validator.validate(&msg).is_err(),
            "unsigned response must be rejected when DNSSEC is enabled"
        );
    }
}
