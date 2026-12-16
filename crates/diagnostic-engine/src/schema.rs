//! Schema validation for diagnostic reports

use anyhow::Result;
use schemars::{JsonSchema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::finding::ReproductionStatus;
use super::types::{Category, ComponentId, Confidence, Severity, SourceLocation, TruncationInfo};

/// Report schema version
pub const SCHEMA_VERSION: u32 = 1;

/// Diagnostic report schema for validation
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReportSchema {
    pub metadata: ReportMetadataSchema,
    pub summary: String,
    pub findings: Vec<FindingSchema>,
    pub evidence: Vec<EvidenceSchema>,
    pub recommendations: Vec<RecommendationSchema>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReportMetadataSchema {
    pub schema_version: u32,
    pub application_version: String,
    pub build_id: String,
    pub run_id: String,    // Uuid as string for schema
    pub timestamp: String, // DateTime as string for schema
    pub duration_ms: u64,
    pub truncation: TruncationInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingSchema {
    pub id: String,        // FindingId as string
    pub report_id: String, // Uuid as string
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub component_id: ComponentId,
    pub component_name: String,
    pub affected_subsystem: String,
    pub title: String,
    pub observation: String,
    pub expected_baseline: Option<String>,
    pub actual_measurement: Option<String>,
    pub impact: String,
    pub evidence_refs: Vec<String>, // Uuids as strings
    pub source_locations: Vec<SourceLocation>,
    pub related_findings: Vec<String>, // FindingIds as strings
    pub recommended_investigation: Option<String>,
    pub reproduction_status: ReproductionStatus,
    pub timestamp: String,
    pub first_detected: String,
    pub last_detected: String,
    pub occurrence_count: u64,
    pub resolved: bool,
    pub resolved_at: Option<String>,
    pub resolution_notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceSchema {
    pub id: String,
    pub finding_id: String,
    pub evidence_type: EvidenceTypeSchema,
    pub description: String,
    pub data: Value,
    pub source_location: Option<SourceLocation>,
    pub timestamp: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTypeSchema {
    Metric,
    Log,
    Trace,
    Profile,
    Configuration,
    SourceCode,
    NetworkCapture,
    MemorySnapshot,
    CpuProfile,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RecommendationSchema {
    pub id: String,
    pub finding_id: String,
    pub title: String,
    pub description: String,
    pub priority: RecommendationPrioritySchema,
    pub effort: EffortLevelSchema,
    pub risk: RiskLevelSchema,
    pub affected_files: Vec<String>,
    pub verification_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RecommendationPrioritySchema {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EffortLevelSchema {
    Trivial,
    Low,
    Medium,
    High,
    Significant,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevelSchema {
    None,
    Low,
    Medium,
    High,
}

/// Validate a diagnostic report against the schema
pub fn validate_report(report: &Value) -> Result<ValidationResult> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    // Check required fields
    check_required_field(report, "metadata", &mut errors);
    check_required_field(report, "summary", &mut errors);
    check_required_field(report, "findings", &mut errors);
    check_required_field(report, "evidence", &mut errors);
    check_required_field(report, "recommendations", &mut errors);

    if let Some(metadata) = report.get("metadata") {
        validate_metadata(metadata, &mut errors, &mut warnings);
    }

    if let Some(findings) = report.get("findings").and_then(|v| v.as_array()) {
        validate_findings(findings, &mut errors, &mut warnings);
    }

    if let Some(evidence) = report.get("evidence").and_then(|v| v.as_array()) {
        validate_evidence(evidence, &mut errors, &mut warnings);
    }

    if let Some(recs) = report.get("recommendations").and_then(|v| v.as_array()) {
        validate_recommendations(recs, &mut errors, &mut warnings);
    }

    Ok(ValidationResult {
        valid: errors.is_empty(),
        errors,
        warnings,
    })
}

#[allow(clippy::ptr_arg)]
fn check_required_field(obj: &Value, field: &str, errors: &mut Vec<String>) {
    if obj.get(field).is_none() {
        errors.push(format!("Missing required field: {}", field));
    }
}

#[allow(clippy::ptr_arg)]
fn validate_metadata(metadata: &Value, errors: &mut Vec<String>, warnings: &mut Vec<String>) {
    check_required_field(metadata, "schema_version", errors);
    check_required_field(metadata, "application_version", errors);
    check_required_field(metadata, "build_id", errors);
    check_required_field(metadata, "run_id", errors);
    check_required_field(metadata, "timestamp", errors);
    check_required_field(metadata, "duration_ms", errors);
    check_required_field(metadata, "truncation", errors);

    if let Some(version) = metadata.get("schema_version").and_then(|v| v.as_u64()) {
        if version != SCHEMA_VERSION as u64 {
            warnings.push(format!(
                "Schema version mismatch: expected {}, got {}",
                SCHEMA_VERSION, version
            ));
        }
    }
}

#[allow(clippy::ptr_arg)]
fn validate_findings(findings: &[Value], errors: &mut Vec<String>, warnings: &mut Vec<String>) {
    const MAX_FINDINGS: usize = 20;

    if findings.len() > MAX_FINDINGS {
        errors.push(format!(
            "Too many findings: {} > {}",
            findings.len(),
            MAX_FINDINGS
        ));
    }

    for (i, finding) in findings.iter().enumerate() {
        validate_finding(finding, i, errors, warnings);
    }
}

#[allow(clippy::ptr_arg)]
fn validate_finding(
    finding: &Value,
    index: usize,
    errors: &mut Vec<String>,
    _warnings: &mut Vec<String>,
) {
    let prefix = format!("finding[{}]", index);
    const MAX_EVIDENCE_PER_FINDING: usize = 3;
    const MAX_RECOMMENDATIONS_PER_FINDING: usize = 5;

    check_required_field(finding, "id", errors);
    check_required_field(finding, "report_id", errors);
    check_required_field(finding, "severity", errors);
    check_required_field(finding, "confidence", errors);
    check_required_field(finding, "category", errors);
    check_required_field(finding, "component_id", errors);
    check_required_field(finding, "title", errors);
    check_required_field(finding, "observation", errors);
    check_required_field(finding, "impact", errors);

    if let Some(evidence_refs) = finding.get("evidence_refs").and_then(|v| v.as_array()) {
        if evidence_refs.len() > MAX_EVIDENCE_PER_FINDING {
            errors.push(format!(
                "{}.evidence_refs: too many evidence references: {} > {}",
                prefix,
                evidence_refs.len(),
                MAX_EVIDENCE_PER_FINDING
            ));
        }
    }

    if let Some(recs) = finding.get("recommendations").and_then(|v| v.as_array()) {
        if recs.len() > MAX_RECOMMENDATIONS_PER_FINDING {
            errors.push(format!(
                "{}.recommendations: too many recommendations: {} > {}",
                prefix,
                recs.len(),
                MAX_RECOMMENDATIONS_PER_FINDING
            ));
        }
    }

    // Validate severity
    if let Some(severity) = finding.get("severity").and_then(|v| v.as_str()) {
        if !matches!(severity, "info" | "low" | "medium" | "high" | "critical") {
            errors.push(format!("{}.severity: invalid value '{}'", prefix, severity));
        }
    }

    // Validate confidence
    if let Some(confidence) = finding.get("confidence").and_then(|v| v.as_str()) {
        if !matches!(confidence, "low" | "medium" | "high" | "verified") {
            errors.push(format!(
                "{}.confidence: invalid value '{}'",
                prefix, confidence
            ));
        }
    }

    // Validate category
    if let Some(category) = finding.get("category").and_then(|v| v.as_str()) {
        let valid_categories = [
            "performance",
            "memory",
            "cpu",
            "network",
            "dns_pipeline",
            "cache",
            "security",
            "reliability",
            "configuration",
            "dependency",
            "async_runtime",
            "lock_contention",
            "storage",
        ];
        if !valid_categories.contains(&category) {
            errors.push(format!("{}.category: invalid value '{}'", prefix, category));
        }
    }
}

#[allow(clippy::ptr_arg)]
fn validate_evidence(evidence: &[Value], errors: &mut Vec<String>, _warnings: &mut Vec<String>) {
    for (i, ev) in evidence.iter().enumerate() {
        let prefix = format!("evidence[{}]", i);

        check_required_field(ev, "id", errors);
        check_required_field(ev, "finding_id", errors);
        check_required_field(ev, "evidence_type", errors);
        check_required_field(ev, "description", errors);
        check_required_field(ev, "data", errors);
        check_required_field(ev, "timestamp", errors);
        check_required_field(ev, "size_bytes", errors);

        if let Some(size) = ev.get("size_bytes").and_then(|v| v.as_u64()) {
            if size > super::types::Evidence::MAX_SIZE as u64 {
                errors.push(format!(
                    "{}.size_bytes: evidence too large: {} > {}",
                    prefix,
                    size,
                    super::types::Evidence::MAX_SIZE
                ));
            }
        }
    }
}

#[allow(clippy::ptr_arg)]
fn validate_recommendations(recs: &[Value], errors: &mut Vec<String>, _warnings: &mut Vec<String>) {
    for (i, rec) in recs.iter().enumerate() {
        let _prefix = format!("recommendations[{}]", i);

        check_required_field(rec, "id", errors);
        check_required_field(rec, "finding_id", errors);
        check_required_field(rec, "title", errors);
        check_required_field(rec, "description", errors);
        check_required_field(rec, "priority", errors);
        check_required_field(rec, "effort", errors);
        check_required_field(rec, "risk", errors);
    }
}

/// Validation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationResult {
    pub fn is_valid(&self) -> bool {
        self.valid && self.errors.is_empty()
    }

    pub fn add_error(&mut self, error: String) {
        self.errors.push(error);
        self.valid = false;
    }

    pub fn add_warning(&mut self, warning: String) {
        self.warnings.push(warning);
    }
}

/// Generate JSON Schema for the report
pub fn generate_report_schema() -> Value {
    let generator = SchemaGenerator::default();
    let schema = generator.into_root_schema_for::<ReportSchema>();
    serde_json::to_value(schema).unwrap_or(json!({}))
}
