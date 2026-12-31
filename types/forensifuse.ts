export type Facet = 'IOC' | 'MEM' | 'NET' | 'DROP' | 'TRUST';

export type Polarity = -1 | 0 | 1;

export type SourceChannel = 'disk' | 'memory' | 'event' | 'sysmon' | 'manual' | string;

export type HashAlgorithm = 'sha256' | 'sha1' | 'md5' | 'imphash' | 'unknown' | string;

export interface EvidenceRecord {
  record_id: string;
  case_id: string;
  host_id: string;
  source_channel: SourceChannel;
  source_reference: string;
  actor_process_guid: string | null;
  image_path: string | null;
  content_hash: string | null;
  hash_algorithm: HashAlgorithm | null;
  instance_key: string | null;
  object_role: string | null;
  facet: Facet;
  polarity: Polarity;
  strength: number;
  timestamp: string | null;
  timezone: string | null;
  owner: string | null;
  event_kind?: string | null;
}

export interface IngestionSummary {
  filename: string;
  format: 'json' | 'jsonl' | 'csv' | 'sysmon_jsonl' | 'volatility_json' | 'manual' | 'sample';
  totalParsed: number;
  validRecords: number;
  invalidRecords: number;
  missingFields: Record<string, number>;
  errors: string[];
  timestamp: string;
}

export type AssociationRule =
  | 'image_path'
  | 'content_hash'
  | 'transitive_path_hash'
  | 'actor_guid';

export interface ComponentInfo {
  component_id: string;
  record_ids: string[];
  size: number;
  distinct_guids: string[];
  is_mixed_guid: boolean;
  records_without_guid: number;
  case_id: string;
  host_id: string;
}

export interface AssociationResult {
  rule: AssociationRule;
  rule_label: string;
  total_records: number;
  total_components: number;
  mixed_guid_components: number;
  records_in_mixed_guid: number;
  records_without_guid: number;
  components: ComponentInfo[];
  size_distribution: { size: number; count: number }[];
  is_control: boolean;
}

export type FusionMethodId =
  | 'naive'
  | 'geometric'
  | 'max_group'
  | 'ess'
  | 'grouped_dempster'
  | 'ungrouped_dempster'
  | 'global_yager'
  | 'lr_counts'
  | 'lr_groups';

export interface EvidenceTraceItem {
  record_id: string;
  group_id: string;
  facet: Facet;
  polarity: Polarity;
  source_channel: string;
  source_reference: string;
  raw_strength: number;
  rank: number;
  weight: number;
  weighted_contribution: number;
}

export interface GroupContribution {
  group_id: string;
  component_id: string;
  facet: Facet;
  polarity: Polarity;
  record_count: number;
  naive_sum: number;
  geometric_sum: number;
  max_strength: number;
  ess_sum: number;
  items: EvidenceTraceItem[];
}

export interface FusionMethodScore {
  method: FusionMethodId;
  label: string;
  raw_score: number;
  adjusted_score: number;
  positive_total: number;
  negative_total: number;
  implemented: boolean;
  notes?: string;
}

export interface FusionResult {
  delta: number;
  rho_max: number;
  rho_applied: number;
  bias_b: number;
  positive_total: number;
  negative_total: number;
  net_score: number;
  adjusted_net_score: number;
  facet_totals: Record<Facet, { positive: number; negative: number; net: number; count: number }>;
  groups: GroupContribution[];
  trace: EvidenceTraceItem[];
  method_scores: FusionMethodScore[];
}

export type MismatchType = 'hash' | 'owner' | 'timestamp';
export type MismatchStatus = 'pending' | 'reviewed' | 'accepted' | 'rejected';

export interface MismatchFlag {
  flag_id: string;
  type: MismatchType;
  severity: number;
  record_id_a: string;
  record_id_b: string;
  source_ref_a: string;
  source_ref_b: string;
  value_a: string;
  value_b: string;
  case_id: string;
  host_id: string;
  object_role: string;
  status: MismatchStatus;
  reason: string;
}

export type StressCondition =
  | 'iid'
  | 'key_drop'
  | 'shared_path'
  | 'coupled_entities'
  | 'extreme_redundancy'
  | 'independent'
  | 'generator_b'
  | 'b_low_prevalence'
  | 'b_high_prevalence';

export interface CalibrationMap {
  mean: number;
  std: number;
  slope_a: number;
  intercept_c: number;
  n_pos: number;
  n_neg: number;
}

export interface ReliabilityBin {
  bin_index: number;
  lower: number;
  upper: number;
  count: number;
  mean_pred: number;
  mean_obs: number;
}

export interface CalibrationMetrics {
  brier: number;
  ece: number;
  log_loss: number;
  roc_auc: number;
  bins: ReliabilityBin[];
}

export interface EvaluationMethodRow {
  method: string;
  brier: number;
  ece: number;
  log_loss: number;
  roc_auc: number;
  bins: ReliabilityBin[];
}

export interface SyntheticEvaluationResult {
  seed: number;
  condition: StressCondition;
  n_scenarios: number;
  dev_count: number;
  cal_count: number;
  test_count: number;
  methods: EvaluationMethodRow[];
  geometric_map: CalibrationMap;
  timestamp: string;
}

export interface InvestigationState {
  investigation_id: string;
  title: string;
  dataset_type: 'sample' | 'uploaded' | 'sysmon_audit' | 'synthetic';
  status: 'ready' | 'analyzed' | 'needs_review';
  records: EvidenceRecord[];
  ingestion_summary: IngestionSummary | null;
  active_rule: AssociationRule;
  case_sensitive_paths: boolean;
  association_results: Record<AssociationRule, AssociationResult> | null;
  fusion_result: FusionResult | null;
  mismatch_flags: MismatchFlag[];
  synthetic_evaluation: SyntheticEvaluationResult | null;
}

export interface AppSettings {
  analysisMode: 'client' | 'api';
  persistSession: boolean;
  biasB: number;
  defaultSeed: number;
  defaultCondition: StressCondition;
  defaultScenarios: number;
  includeMismatchesInPdf: boolean;
  includeTraceInPdf: boolean;
}
