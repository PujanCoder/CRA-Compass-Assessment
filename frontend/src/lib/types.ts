export type Role = "super_admin" | "org_admin" | "security_analyst" | "compliance_officer" | "viewer";

export type Severity = "critical" | "high" | "medium" | "low" | "none" | "unknown";
export type AssessmentStatus =
  | "confirmed_affected"
  | "potentially_affected"
  | "not_affected"
  | "under_investigation"
  | "insufficient_evidence";
export type Confidence = "high" | "medium" | "low" | "unknown";
export type Reachability =
  | "none"
  | "dependency_presence"
  | "static_call_path"
  | "runtime_evidence"
  | "manual_assessment"
  | "unknown";
export type ReviewStatus = "pending" | "approved" | "rejected" | "changes_requested";
export type VEXStatus = "not_affected" | "affected" | "fixed" | "under_investigation";
export type ReportType = "early_warning" | "vulnerability_notification" | "final_report";
export type ReportStatus = "draft" | "in_review" | "approved" | "submitted" | "superseded";
export type IncidentStatus = "draft" | "open" | "investigating" | "contained" | "reporting" | "closed";
export type IncidentType = "actively_exploited_vulnerability" | "severe_security_incident" | "vulnerability";
export type ComplianceStatus =
  | "not_assessed"
  | "in_progress"
  | "compliant"
  | "partially_compliant"
  | "non_compliant"
  | "not_applicable";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_superadmin: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface Organisation {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  created_at: string;
}

export interface Membership {
  id: string;
  organisation_id: string;
  user_id: string | null;
  role: Role;
  status: "active" | "invited" | "suspended";
  invited_email: string | null;
  joined_at: string | null;
}

export interface MeResponse {
  user: User;
  organisation: Organisation | null;
  role: Role | null;
  memberships: Membership[];
  organisations: Organisation[];
  csrf_token: string;
}

export interface AuthResponse {
  csrf_token: string;
  expires_at: string;
  user: User;
  organisation: Organisation | null;
  role: Role | null;
}

export interface Product {
  id: string;
  organisation_id: string;
  name: string;
  description: string | null;
  manufacturer: string | null;
  version: string;
  category: string | null;
  release_date: string | null;
  development_environment: string | null;
  operating_systems: string[];
  deployment_model: string | null;
  technical_contact: string | null;
  status: "active" | "archived";
  created_at: string;
  updated_at: string;
  sbom_count: number;
  vulnerability_count: number;
  critical_count: number;
  open_assessments: number;
}

export interface ProductVersion {
  id: string;
  product_id: string;
  version: string;
  release_date: string | null;
  notes: string | null;
  is_current: boolean;
  created_at: string;
}

export interface SBOM {
  id: string;
  organisation_id: string;
  product_id: string;
  format: string;
  spec_version: string | null;
  serial_number: string | null;
  filename: string | null;
  sha256: string;
  size_bytes: number;
  status: string;
  source: string;
  tool: string | null;
  tool_version: string | null;
  component_count: number;
  error: string | null;
  metadata_extra: Record<string, unknown>;
  created_at: string;
  parsed_at: string | null;
}

export interface Component {
  id: string;
  name: string;
  version: string | null;
  purl: string | null;
  ecosystem: string | null;
  supplier: string | null;
  licenses: string[];
  hashes: Record<string, string>;
  component_type: string | null;
  scope: string | null;
  is_direct: boolean;
}

export interface Vulnerability {
  id: string;
  canonical_id: string;
  cve_id: string | null;
  ghsa_id: string | null;
  osv_id: string | null;
  summary: string | null;
  details: string | null;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_version: string | null;
  published_at: string | null;
  modified_at: string | null;
  primary_source: string | null;
  aliases: string[];
  references: { type?: string; url?: string }[];
  is_known_exploited: boolean;
  kev_due_date: string | null;
  kev_required_action: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  epss_date: string | null;
  fixed_versions: string[];
  data_sources: string[];
  affected_packages: Record<string, unknown>[];
  last_synced_at: string | null;
}

export interface VulnerabilityDetail extends Vulnerability {
  source_records: { source: string; source_id: string; fetched_at: string | null; payload_hash: string | null }[];
  product_matches: {
    id: string;
    product_id: string;
    component_name: string | null;
    component_version: string | null;
    installed_version: string | null;
    fixed_version: string | null;
    matched_range: string | null;
    status: string;
  }[];
  assessments: {
    id: string;
    product_id: string;
    status: AssessmentStatus;
    confidence: Confidence;
    reachability: Reachability;
    review_status: ReviewStatus;
    reasoning: string;
  }[];
}

export interface ProductVulnerability {
  id: string;
  product_id: string;
  component_id: string;
  vulnerability_id: string;
  component_name: string | null;
  component_version: string | null;
  vulnerability: Vulnerability | null;
  matched_range: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  status: string;
  first_seen_at: string | null;
  last_seen_at: string | null;
}

export interface Assessment {
  id: string;
  organisation_id: string;
  product_id: string;
  vulnerability_id: string;
  component_id: string | null;
  status: AssessmentStatus;
  confidence: Confidence;
  reachability: Reachability;
  reasoning: string;
  factors: Record<string, unknown>;
  evidence_refs: string[];
  source_refs: Record<string, unknown>[];
  analyst_notes: string | null;
  review_status: ReviewStatus;
  review_comment: string | null;
  assessed_by_id: string | null;
  assessed_at: string | null;
  reviewer_id: string | null;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
  vulnerability_identifier: string | null;
}

export interface VEXStatement {
  id: string;
  organisation_id: string;
  product_id: string;
  vulnerability_id: string;
  component_id: string | null;
  status: VEXStatus;
  justification: string | null;
  impact_statement: string | null;
  action_statement: string | null;
  output_format: "cyclonedx" | "csaf";
  version: string;
  author: string | null;
  document: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  vulnerability_identifier: string | null;
}

export interface Evidence {
  id: string;
  organisation_id: string;
  product_id: string | null;
  evidence_type: string;
  title: string;
  source: string;
  source_url: string | null;
  collected_at: string;
  collection_method: string;
  content: string | null;
  sha256: string;
  size_bytes: number;
  content_type: string;
  related_vulnerability_id: string | null;
  related_assessment_id: string | null;
  related_incident_id: string | null;
  metadata_extra: Record<string, unknown>;
  verification_status: "unverified" | "verified" | "tampered";
  verified_at: string | null;
  created_at: string;
}

export interface Requirement {
  id: string;
  requirement_id: string;
  reference: string;
  title: string;
  description: string;
  applicability: string | null;
  required_evidence: string[];
  category: "legal_requirement" | "technical_interpretation" | "internal_recommendation";
  source_reference: string;
  source_url: string | null;
  document_version: string | null;
  last_verified_at: string | null;
  sort_order: number;
}

export type VerificationLevel =
  | "not_assessed"
  | "self_declared"
  | "evidence_submitted"
  | "technically_verified"
  | "independently_assessed";

export interface ComplianceMapping {
  id: string;
  product_id: string;
  requirement_id: string;
  status: ComplianceStatus;
  notes: string | null;
  evidence_ids: string[];
  verification_level: VerificationLevel;
  responsible_person: string | null;
  review_date: string | null;
  assessed_at: string | null;
  updated_at: string;
  requirement: Requirement | null;
}

export interface ProductCompliance {
  product_id: string;
  summary: Record<string, number>;
  mappings: ComplianceMapping[];
  disclaimer: string;
}

export interface Deadline {
  stage: ReportType;
  label: string;
  due_at: string | null;
  basis: string;
  state: string;
  hours_remaining: number | null;
  description: string;
}

export interface Incident {
  id: string;
  organisation_id: string;
  reference: string;
  title: string;
  description: string;
  incident_type: IncidentType;
  severity: Severity;
  status: IncidentStatus;
  vulnerability_id: string | null;
  detected_at: string | null;
  awareness_at: string | null;
  actively_exploited: boolean;
  reportable: boolean;
  reportability_rationale: string | null;
  corrective_measures: string | null;
  corrective_measure_available_at: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
  products: { id: string; product_id: string; affected_versions: string | null }[];
  deadlines: Deadline[];
  report_count: number;
}

export interface TimelineEntry {
  id: string;
  event_type: string;
  title: string;
  description: string | null;
  occurred_at: string;
  evidence_id: string | null;
  created_at: string;
}

export interface Report {
  id: string;
  organisation_id: string;
  incident_id: string;
  report_type: ReportType;
  status: ReportStatus;
  version: number;
  content: Record<string, unknown>;
  due_at: string | null;
  submitted_at: string | null;
  submission_reference: string | null;
  submission_channel: string | null;
  approved_at: string | null;
  sha256: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends Incident {
  timeline: TimelineEntry[];
  reports: Report[];
}

export interface Notification {
  id: string;
  notification_type: string;
  severity: Severity;
  title: string;
  message: string;
  link: string | null;
  read_at: string | null;
  created_at: string;
}

export interface AuditLog {
  id: string;
  organisation_id: string | null;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  entity_type: string | null;
  entity_id: string | null;
  changes: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface DashboardOverview {
  totals: {
    products: number;
    active_products: number;
    sboms: number;
    components: number;
    vulnerabilities: number;
    known_exploited: number;
    unresolved_assessments: number;
    pending_reviews: number;
    open_incidents: number;
    reports_in_progress: number;
    evidence_records: number;
  };
  severity_distribution: Record<string, number>;
  remediation: { total_matches: number; resolved: number; progress_percent: number };
  vex: Record<string, number>;
  compliance: Record<string, number>;
  trend: { week: string; critical: number; high: number; other: number }[];
  upcoming_deadlines: (Deadline & { incident_id: string; reference: string; title: string })[];
  evidence: {
    total: number;
    verified: number;
    tampered: number;
    verification_rate: number;
    by_type: Record<string, number>;
  };
  top_products: { id: string; name: string; version: string; vulnerabilities: number; critical: number }[];
  data_freshness: { source: string; last_success_at: string | null; status: string | null }[];
  ai_enabled: boolean;
  generated_at: string;
}

export interface ToolStatus {
  name: string;
  available: boolean;
  path: string | null;
  version: string | null;
  install_hint: string;
}

export interface IntegrationEntry {
  kind: string;
  name: string;
  category: string;
  requires_credentials: boolean;
  description: string;
  enabled: boolean;
  configured: boolean;
  last_status: string | null;
  last_error: string | null;
  config: Record<string, unknown>;
  runtime_status: string | null;
  install_hint: string | null;
}

export interface SyncReport {
  components_scanned: number;
  vulnerabilities_found: number;
  new_vulnerabilities: number;
  associations: number;
  kev_matches: number;
  critical_findings: number;
  duration_ms: number;
  errors: string[];
  sources: {
    source: string;
    available: boolean;
    stale: boolean;
    fetched_at: string | null;
    message: string | null;
    cached_entries: number;
  }[];
}
