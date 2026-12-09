export type EntityType = 'person' | 'device' | 'file' | 'account' | 'event' | 'ip';

export type UserRole = 'admin' | 'investigator' | 'viewer';

export interface User {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  email_verified?: boolean;
  email_verified_at?: string | null;
  created_at?: string;
}

export interface AuditLogEntry {
  id: string;
  case_id?: string | null;
  user_id: string;
  user_name: string;
  user_role: string;
  action: string;
  target_type: string;
  target_id: string;
  details?: string;
  timestamp: string;
}

export interface EvidenceEntity {
  id: string;
  name: string;
  type: EntityType;
  description?: string;
  timestamp?: string;
  metadata?: Record<string, string>;
  x?: number;
  y?: number;
  vx?: number;
  vy?: number;
}

export interface EvidenceRelation {
  id: string;
  source: string;
  target: string;
  label: string;
  confidence?: number;
  timestamp?: string;
}

export interface IndirectPath {
  source: string;
  target: string;
  hops: number;
  path: string[];
  explanation: string;
}

export interface WarshallInference {
  from: string;
  through: string;
  to: string;
  formula?: string;
}

export interface WarshallStep {
  k: number;
  description: string;
  pivot_idx?: number | null;
  pivot_node: string | null;
  new_count?: number;
  new_inferences?: WarshallInference[];
  matrix: number[][];
}

export interface PropertyCheck {
  holds: boolean;
  witness: string;
}

export interface SetTheoryAnalysis {
  entity_sets: Record<string, string[]>;
  cardinalities: Record<string, number>;
  pie_3_sets: {
    formula: string;
    set_names: string[];
    card_a: number;
    card_b: number;
    card_c: number;
    inter_ab: number;
    inter_ac: number;
    inter_bc: number;
    inter_abc: number;
    calculated_union: number;
    actual_union: number;
    is_disjoint: boolean;
  };
  universe_size: number;
  is_partition_valid: boolean;
}

export interface RelationCompositionData {
  nodes: string[];
  M_R: number[][];
  M_S: number[][];
  M_Comp: number[][];
  witnesses: Array<{
    i: string;
    k: string;
    j: string;
    statement: string;
  }>;
  total_composed_pairs: number;
}

export interface FunctionAnalysisData {
  is_function: boolean;
  domain: string[];
  codomain: string[];
  mapping: Record<string, string>;
  injective: PropertyCheck;
  surjective: PropertyCheck;
  bijective: PropertyCheck;
  range: string[];
}

export interface QuotientClass {
  class_rep: string;
  elements: string[];
  cardinality: number;
}

export interface RelationsAnalysis {
  nodes: string[];
  initial_matrix: number[][];
  closure_matrix: number[][];
  steps: WarshallStep[];
  indirect_connections: IndirectPath[];
  properties: {
    reflexive: PropertyCheck;
    symmetric: PropertyCheck;
    antisymmetric: PropertyCheck;
    transitive: PropertyCheck;
  };
  quotient_set: QuotientClass[];
  direct_count: number;
  total_closure_pairs: number;
  evaluation: {
    naive_links: number;
    typed_links: number;
    false_links_removed: number;
    reduction_percentage: number;
  };
}

export interface NfaToDfaData {
  nfa: {
    states: string[];
    alphabet: string[];
    start_state: string;
    accept_states: string[];
    transitions: Record<string, Record<string, string[]>>;
  };
  subset_construction_table: Array<{
    dfa_state: string;
    nfa_subset: string[];
    is_accept: boolean;
    transitions: Record<string, string>;
  }>;
  dfa: {
    states: string[];
    start_state: string;
    accept_states: string[];
    transitions: Record<string, Record<string, string>>;
  };
}

export interface DFAExecutionStep {
  step: number;
  symbol: string;
  state: string;
  accepted: boolean;
}

export interface DFAAnalysis {
  formal_definition: {
    Q: string[];
    Sigma: string[];
    q0: string;
    F: string[];
    description: string;
  };
  input_sequence: string[];
  final_state: string;
  is_accepted: boolean;
  execution_trace: DFAExecutionStep[];
  transitions: Record<string, Record<string, string>>;
}

export interface RegexCategoryMatch {
  name: string;
  regex: string;
  dsct_family: string;
  matches: string[];
  count: number;
}

export interface ParseTreeNode {
  name: string;
  type: 'terminal' | 'non-terminal';
  children?: ParseTreeNode[];
}

export interface CFGAnalysis {
  grammar: {
    variables: string[];
    terminals: string[];
    start_symbol: string;
    production_rules: string[];
  };
  parsed_line: string;
  parse_tree: ParseTreeNode;
}

export interface PDAStep {
  step: number;
  input_char: string;
  action: string;
  stack_snapshot: string[];
  state: string;
}

export interface PDAAnalysis {
  formal_definition: {
    states: string[];
    input_alphabet: string[];
    stack_alphabet: string[];
    initial_stack_symbol: string;
    accept_criterion: string;
  };
  input_string: string;
  is_accepted: boolean;
  error_message: string | null;
  final_stack: string[];
  trace: PDAStep[];
}

export interface BenchmarkData {
  nodes_n: number;
  operations_n3: number;
  elapsed_ms: number;
  theoretical_complexity: string;
}

export interface DSCTAnalysisResponse {
  status: string;
  engine: string;
  set_theory: SetTheoryAnalysis;
  relations_and_closure: RelationsAnalysis;
  relation_composition: RelationCompositionData;
  function_analysis: FunctionAnalysisData;
  nfa_to_dfa: NfaToDfaData;
  dfa_analysis: DFAAnalysis;
  regex_analysis: Record<string, RegexCategoryMatch>;
  cfg_analysis: CFGAnalysis;
  pda_analysis: PDAAnalysis;
  benchmarks: BenchmarkData[];
}

export interface TestSuiteResult {
  status: string;
  total_tests: number;
  passed_tests: number;
  all_passed: boolean;
  tests: Array<{ name: string; status: 'PASSED' | 'FAILED' }>;
  raw_output?: string;
}

export interface CaseStudy {
  id: string;
  title: string;
  description: string;
  incidentType: string;
  sampleLogs: string;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
}

export interface AiErrorPayload {
  code: 'MISSING_API_KEY' | 'RATE_LIMITED' | 'API_KEY_INVALID' | 'MODEL_ERROR' | 'NETWORK_ERROR' | 'VALIDATION_ERROR';
  message: string;
  retryable: boolean;
  retryAfterSec?: number;
}

export interface GroundedObservation {
  fact: string;
  citedIds: string[];
  timestamp?: string;
  sourceModule?: string;
}

export interface GroundedHypothesis {
  hypothesis: string;
  confidence: 'High' | 'Medium' | 'Low';
  supportingIds: string[];
  recommendedVerification: string;
}

export interface FactGroundedInvestigationResult {
  mode: string;
  model: string;
  generatedAt: string;
  executiveSummary: string;
  observedEvidence: GroundedObservation[];
  investigativeHypotheses: GroundedHypothesis[];
  citedIds: string[];
  evidenceGaps: string[];
}

export interface HybridDsctAiSynthesis {
  model: string;
  generatedAt: string;
  summary: string;
  observedEngineVerdicts: GroundedObservation[];
  triageHypotheses: GroundedHypothesis[];
  correlatedCaseEntities: Array<{
    iocValue: string;
    iocType: string;
    matchedEntityId: string;
    relationshipNote: string;
  }>;
  suggestedNextChecks: Array<{
    module: 'regex' | 'dfa' | 'cfg' | 'pda' | 'warshall';
    input: string;
    rationale: string;
  }>;
  citedIds: string[];
}

export interface DsctExplanationResult {
  topic: string;
  model: string;
  generatedAt: string;
  plainLanguageSummary: string;
  observedMathematicalFacts: GroundedObservation[];
  forensicSignificance: string;
  investigativeHypotheses: GroundedHypothesis[];
  citedIds: string[];
}

export interface AiExplainRequestSeed {
  id: number;
  targetSubTab: 'investigate' | 'hybrid' | 'explain';
  topic?: 'warshall_step' | 'relation_properties' | 'selected_path' | 'quotient_partition' | 'function_bijectivity' | 'nfa_to_dfa';
  warshallStepIdx?: number;
  relationMode?: 'case' | 'alias' | 'happened_before';
  selectedPath?: {
    source: string;
    target: string;
    hops: number;
    path: string[];
    edgeLabels?: string[];
  };
  question?: string;
}

export type BuddyVisualState =
  | 'ready'
  | 'analyzing'
  | 'path_highlighted'
  | 'proof_verified'
  | 'viewer_restricted'
  | 'fallback';

export interface ActiveGraphPathContext {
  source: string;
  target: string;
  hops: number;
  nodeIds: string[];
  explanation: string;
}

export interface RelationsLiveContext {
  subTab: 'warshall' | 'properties' | 'composition' | 'quotient' | 'functions' | 'benchmarks';
  stepIdx: number;
  relationMode: 'case' | 'alias' | 'happened_before';
}

export interface SqlDbLiveContext {
  comparison: any | null;
  benchmark: any | null;
}

export interface BuddyWorkspaceContext {
  activeTab: string;
  activeTabLabel: string;
  userRole: UserRole;
  userName: string;
  selectedEntityId: string | null;
  activePath: ActiveGraphPathContext | null;
  relationsContext: RelationsLiveContext;
  sqlContext: SqlDbLiveContext;
  activeModal: string | null;
  dfaSequence: string;
  cfgLine: string;
  pdaInput: string;
  dsctSummary?: Record<string, any>;
}

export interface BuddyResponseResult {
  model: string;
  generatedAt: string;
  activeTab: string;
  buddyMood: 'ready' | 'path_highlighted' | 'proof_verified' | 'viewer_restricted';
  headline: string;
  whatsGoingOn: string;
  featureMechanism: string;
  observedEvidence: GroundedObservation[];
  investigativeHypotheses: GroundedHypothesis[];
  citedIds: string[];
  suggestedQuestions: string[];
}

export interface DsctGraphHighlight {
  unit: 'U1' | 'U2' | 'U3' | 'U4' | 'U5' | 'U6';
  title: string;
  subtitle: string;
  accent: 'indigo' | 'violet' | 'emerald' | 'cyan' | 'amber' | 'sky';
  nodeIds: string[];
  edgePairs?: Array<{ source: string; target: string }>;
  clusterGroups?: Array<{ label: string; nodeIds: string[]; color: string }>;
  showIndirectOverride?: boolean;
  focusPath?: { source: string; target: string };
}

export interface ScannedDocumentCheck {
  label: string;
  status: 'passed' | 'warning' | 'info';
  detail: string;
}

export interface ScannedTimelineEvent {
  timestamp: string;
  actor: string;
  summary: string;
}

export interface ScannedDsctPreview {
  indirectPathsCount: number;
  regexIocCount: number;
  sampleIndirectChains: Array<{
    source: string;
    target: string;
    hops: number;
    path: string[];
  }>;
}

export interface CaseDocumentScanResult {
  model: string;
  extractionMode?: 'ai' | 'deterministic_fallback';
  fallbackNotice?: {
    reason: 'RATE_LIMITED';
    httpStatus: 429;
    message: string;
    retryAfterSec?: number;
  };
  scannedAt: string;
  documentTypeDetected: string;
  sourceSummary: string;
  title: string;
  incidentType: string;
  description: string;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  sampleLogs: string;
  timeline: ScannedTimelineEvent[];
  checks: ScannedDocumentCheck[];
  evidenceGaps: string[];
}
