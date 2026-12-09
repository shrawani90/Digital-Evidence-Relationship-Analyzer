import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';

const MODEL_NAME = 'gemini-4-hydrogen';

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

let cachedClient: GoogleGenAI | null = null;
let cachedKey: string | undefined;

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    const err = new Error(
      'Gemini API key is not configured on the server. Add GEMINI_API_KEY in Settings > Secrets to enable AI analysis.'
    ) as Error & { aiCode?: AiErrorPayload['code'] };
    err.aiCode = 'MISSING_API_KEY';
    throw err;
  }

  if (!cachedClient || cachedKey !== apiKey) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
    cachedKey = apiKey;
  }

  return cachedClient;
}

export function classifyGeminiError(err: unknown): AiErrorPayload {
  const anyErr = err as any;
  const rawMessage = typeof anyErr?.message === 'string' ? anyErr.message : String(err || 'Unknown AI error');
  const status = anyErr?.status || anyErr?.statusCode || anyErr?.error?.code;

  if (anyErr?.aiCode === 'MISSING_API_KEY') {
    return {
      code: 'MISSING_API_KEY',
      message: rawMessage,
      retryable: false,
    };
  }

  const lowerMessage = rawMessage.toLowerCase();
  if (
    status === 429 ||
    rawMessage.includes('429') ||
    rawMessage.includes('RESOURCE_EXHAUSTED') ||
    lowerMessage.includes('rate limit') ||
    lowerMessage.includes('too many requests') ||
    lowerMessage.includes('quota')
  ) {
    return {
      code: 'RATE_LIMITED',
      message: 'AI service is temporarily rate-limited (HTTP 429). Deterministic DSCT engines remain active; retry shortly or check quota in Settings > Secrets.',
      retryable: true,
      retryAfterSec: 15,
    };
  }

  if (
    status === 403 ||
    status === 401 ||
    rawMessage.includes('PERMISSION_DENIED') ||
    rawMessage.includes('API_KEY_INVALID') ||
    rawMessage.toLowerCase().includes('api key')
  ) {
    return {
      code: 'API_KEY_INVALID',
      message: 'Gemini API authentication failed. Verify your GEMINI_API_KEY in Settings > Secrets.',
      retryable: false,
    };
  }

  if (rawMessage.includes('ECONNREFUSED') || rawMessage.includes('ETIMEDOUT') || rawMessage.includes('fetch failed') || status === 503 || status === 502) {
    return {
      code: 'NETWORK_ERROR',
      message: 'Unable to reach the Gemini API due to a transient network or upstream outage. Deterministic DSCT results remain available.',
      retryable: true,
      retryAfterSec: 5,
    };
  }

  return {
    code: 'MODEL_ERROR',
    message: `AI analysis could not be completed: ${rawMessage.slice(0, 240)}`,
    retryable: true,
    retryAfterSec: 5,
  };
}

async function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function callGeminiWithRetry<T>(operation: () => Promise<T>, maxRetries = 2): Promise<T> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await operation();
    } catch (err) {
      lastError = err;
      const classified = classifyGeminiError(err);
      if (!classified.retryable || attempt === maxRetries) {
        throw err;
      }
      const backoffMs = Math.min(4000, 650 * Math.pow(2, attempt) + Math.floor(Math.random() * 250));
      await sleep(backoffMs);
    }
  }
  throw lastError;
}

function safeJsonParse<T>(text: string | undefined, fallbackMsg: string): T {
  if (!text || !text.trim()) {
    throw new Error(fallbackMsg);
  }
  const cleaned = text.trim().replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
  return JSON.parse(cleaned) as T;
}

const OBSERVATION_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    fact: { type: Type.STRING, description: 'Strictly observed evidence fact citing exact entity/event/relation IDs and timestamps when available.' },
    citedIds: { type: Type.ARRAY, items: { type: Type.STRING }, description: 'Exact IDs from the provided case payload (e.g. Person_A, Event_Login, rel_1).' },
    timestamp: { type: Type.STRING, description: 'Exact timestamp string from the provided case payload, or "Not recorded" if absent.' },
    sourceModule: { type: Type.STRING, description: 'Originating artifact or DSCT module (e.g. Entity Record, Warshall R+, Regex IOC, Audit Log).' },
  },
  required: ['fact', 'citedIds'],
};

const HYPOTHESIS_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    hypothesis: { type: Type.STRING, description: 'Analytical hypothesis or inferred investigative lead clearly framed as non-proven inference.' },
    confidence: { type: Type.STRING, description: 'One of High, Medium, or Low.' },
    supportingIds: { type: Type.ARRAY, items: { type: Type.STRING }, description: 'Exact IDs from the provided evidence supporting this hypothesis.' },
    recommendedVerification: { type: Type.STRING, description: 'Concrete deterministic check (e.g. Regex pattern, DFA trace, Warshall step, or log review) to validate or refute.' },
  },
  required: ['hypothesis', 'confidence', 'supportingIds', 'recommendedVerification'],
};

export interface CaseEvidenceContext {
  caseId: string;
  caseTitle: string;
  incidentType: string;
  caseDescription: string;
  entities: Array<{
    id: string;
    name: string;
    type: string;
    description?: string;
    timestamp?: string;
  }>;
  relations: Array<{
    id: string;
    source: string;
    target: string;
    label: string;
    timestamp?: string;
    confidence?: number;
  }>;
  indirectPaths: Array<{
    source: string;
    target: string;
    hops: number;
    path: string[];
    explanation: string;
  }>;
  regexIocs?: Record<string, { name: string; matches: string[]; count: number }>;
  auditLogs?: Array<{
    id: string;
    action: string;
    user_name: string;
    user_role: string;
    target_type: string;
    target_id: string;
    details?: string;
    timestamp: string;
  }>;
}

function buildCompactContextBlock(ctx: CaseEvidenceContext): string {
  const entitiesSummary = (ctx.entities || []).slice(0, 60).map((e) => ({
    id: e.id,
    name: e.name,
    type: e.type,
    timestamp: e.timestamp || null,
    description: e.description ? e.description.slice(0, 180) : null,
  }));

  const relationsSummary = (ctx.relations || []).slice(0, 90).map((r) => ({
    id: r.id,
    source: r.source,
    label: r.label,
    target: r.target,
    timestamp: r.timestamp || null,
    confidence: r.confidence ?? null,
  }));

  const indirectSummary = (ctx.indirectPaths || []).slice(0, 40).map((p) => ({
    source: p.source,
    target: p.target,
    hops: p.hops,
    path: p.path,
  }));

  const iocSummary = ctx.regexIocs
    ? Object.entries(ctx.regexIocs).map(([key, v]) => ({
        category: key,
        name: v.name,
        count: v.count,
        matches: (v.matches || []).slice(0, 15),
      }))
    : [];

  const auditSummary = (ctx.auditLogs || []).slice(0, 15).map((a) => ({
    id: a.id,
    action: a.action,
    actor: `${a.user_name} (${a.user_role})`,
    target: `${a.target_type}:${a.target_id}`,
    timestamp: a.timestamp,
    details: a.details ? a.details.slice(0, 140) : null,
  }));

  return JSON.stringify(
    {
      case: {
        id: ctx.caseId,
        title: ctx.caseTitle,
        incidentType: ctx.incidentType,
        description: ctx.caseDescription,
      },
      entities: entitiesSummary,
      directRelations: relationsSummary,
      transitiveClosurePaths: indirectSummary,
      extractedRegexIOCs: iocSummary,
      recentAuditLogs: auditSummary,
    },
    null,
    2
  );
}

export async function runFactGroundedInvestigation(params: {
  mode: 'case_summary' | 'path_explanation' | 'anomaly_hypotheses' | 'custom_question';
  context: CaseEvidenceContext;
  question?: string;
  selectedPath?: { source: string; target: string; hops: number; path: string[]; edgeLabels?: string[] };
}): Promise<FactGroundedInvestigationResult> {
  const ai = getGeminiClient();
  const evidenceJson = buildCompactContextBlock(params.context);

  const modeDirectives: Record<string, string> = {
    case_summary:
      'Produce a concise, court-ready forensic brief of the active case. Separate strictly Observed Evidence (direct entities, direct edges, Warshall transitive paths, extracted IOCs, and audit entries) from Investigative Hypotheses (unverified motives, potential attack stages, or leads).',
    path_explanation:
      'Explain the selected source-to-target evidence pathway in plain forensic language, walking hop-by-hop through every entity ID, relation predicate, and timestamp, and clearly separating the mathematically proven chain (Observed Evidence) from plausible investigative interpretations (Investigative Hypotheses).',
    anomaly_hypotheses:
      'Identify suspicious chains, high-risk indirect connections, anomalous IOC indicators, or custody gaps grounded strictly in the provided case artifacts. Keep every observed artifact in Observed Evidence and every anomaly theory in Investigative Hypotheses with concrete verification steps.',
    custom_question:
      'Answer the investigator question using ONLY the provided case evidence, transitive closure paths, IOCs, and audit logs. If the evidence does not contain an answer, state the gap explicitly instead of speculating as fact.',
  };

  const userPrompt = [
    `TASK MODE: ${params.mode}`,
    `DIRECTIVE: ${modeDirectives[params.mode] || modeDirectives.case_summary}`,
    params.selectedPath ? `SELECTED PATH FOCUS: ${JSON.stringify(params.selectedPath)}` : '',
    params.question ? `INVESTIGATOR QUESTION: ${params.question.slice(0, 800)}` : '',
    `ACTIVE CASE EVIDENCE JSON:\n${evidenceJson}`,
  ]
    .filter(Boolean)
    .join('\n\n');

  const systemInstruction = [
    'You are a Fact-Grounded Digital Forensics Investigation Analyst inside the Digital Evidence Relationship Analyzer.',
    'STRICT GROUNDING RULES:',
    '1. Every claim in "observedEvidence" MUST come verbatim from the provided ACTIVE CASE EVIDENCE JSON.',
    '2. Cite exact entity IDs, relation IDs, event IDs, IOC values, and timestamps exactly as provided in the JSON. Never invent IDs, timestamps, IP addresses, or hashes.',
    '3. Keep "observedEvidence" strictly factual (zero speculation). Put all inferences, attribution theories, anomaly explanations, or next-step leads strictly inside "investigativeHypotheses".',
    '4. Be concise, precise, and forensic-grade: 3-6 observations and 2-4 hypotheses max.',
    '5. Populate "citedIds" with the deduplicated list of exact entity/event/relation/audit IDs cited anywhere in your response.',
  ].join('\n');

  const response = await callGeminiWithRetry(() =>
    ai.models.generateContent({
      model: MODEL_NAME,
      contents: userPrompt,
      config: {
        systemInstruction,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            executiveSummary: { type: Type.STRING, description: '2-4 sentence grounded summary citing exact IDs.' },
            observedEvidence: { type: Type.ARRAY, items: OBSERVATION_SCHEMA },
            investigativeHypotheses: { type: Type.ARRAY, items: HYPOTHESIS_SCHEMA },
            citedIds: { type: Type.ARRAY, items: { type: Type.STRING } },
            evidenceGaps: { type: Type.ARRAY, items: { type: Type.STRING }, description: 'Missing timestamps, unverified edges, or data gaps.' },
          },
          required: ['executiveSummary', 'observedEvidence', 'investigativeHypotheses', 'citedIds', 'evidenceGaps'],
        },
      },
    })
  );

  const parsed = safeJsonParse<Omit<FactGroundedInvestigationResult, 'mode' | 'model' | 'generatedAt'>>(
    response.text,
    'Empty structured response from Gemini.'
  );

  return {
    mode: params.mode,
    model: MODEL_NAME,
    generatedAt: new Date().toISOString(),
    executiveSummary: parsed.executiveSummary || '',
    observedEvidence: Array.isArray(parsed.observedEvidence) ? parsed.observedEvidence : [],
    investigativeHypotheses: Array.isArray(parsed.investigativeHypotheses) ? parsed.investigativeHypotheses : [],
    citedIds: Array.isArray(parsed.citedIds) ? Array.from(new Set(parsed.citedIds)) : [],
    evidenceGaps: Array.isArray(parsed.evidenceGaps) ? parsed.evidenceGaps : [],
  };
}

export async function runHybridDsctAnalysis(params: {
  context: CaseEvidenceContext;
  submittedLogs: string;
  submittedDfaSequence: string;
  submittedCfgLine: string;
  submittedPdaInput: string;
  deterministicOutputs: {
    regex_analysis: Record<string, any>;
    dfa_analysis: any;
    cfg_analysis: any;
    pda_analysis: any;
  };
}): Promise<HybridDsctAiSynthesis> {
  const ai = getGeminiClient();
  const evidenceJson = buildCompactContextBlock(params.context);

  const deterministicSnapshot = {
    regexIOCs: Object.entries(params.deterministicOutputs.regex_analysis || {}).map(([k, v]: [string, any]) => ({
      key: k,
      name: v?.name,
      count: v?.count ?? 0,
      matches: (v?.matches || []).slice(0, 15),
    })),
    dfa: {
      inputSequence: params.deterministicOutputs.dfa_analysis?.input_sequence,
      finalState: params.deterministicOutputs.dfa_analysis?.final_state,
      isAccepted: params.deterministicOutputs.dfa_analysis?.is_accepted,
      stepsCount: params.deterministicOutputs.dfa_analysis?.execution_trace?.length ?? 0,
    },
    cfg: {
      parsedLine: params.deterministicOutputs.cfg_analysis?.parsed_line,
      rootNode: params.deterministicOutputs.cfg_analysis?.parse_tree?.name,
      childrenCount: params.deterministicOutputs.cfg_analysis?.parse_tree?.children?.length ?? 0,
    },
    pda: {
      inputString: params.deterministicOutputs.pda_analysis?.input_string,
      isAccepted: params.deterministicOutputs.pda_analysis?.is_accepted,
      errorMessage: params.deterministicOutputs.pda_analysis?.error_message || null,
      finalStack: params.deterministicOutputs.pda_analysis?.final_stack,
    },
  };

  const prompt = [
    'You are performing HYBRID DETERMINISTIC DSCT + AI FORENSIC TRIAGE.',
    'The deterministic Python DSCT engine has ALREADY run Regex IOC extraction, DFA attack-sequence simulation, CFG syntax parsing, and PDA stack validation.',
    'NEVER contradict or override the deterministic acceptance/rejection verdicts below.',
    'Instead:',
    '1. Summarize what the deterministic engines proved in "observedEngineVerdicts" (citing exact IOC values, DFA states, CFG tokens, PDA stack outcomes, and any matching case entity IDs).',
    '2. Correlate extracted IOCs with existing case entities in "correlatedCaseEntities" (only use real entity IDs from the case JSON, or "UNMAPPED_NEW_IOC" if not yet in the case).',
    '3. Provide grounded "triageHypotheses" clearly separated from deterministic facts.',
    '4. Recommend 2-4 concrete "suggestedNextChecks" using valid inputs for regex, dfa (alphabet {s,a,l,e,x}), cfg, pda (nested brackets), or warshall.',
    '',
    `DETERMINISTIC PYTHON DSCT RESULTS:\n${JSON.stringify(deterministicSnapshot, null, 2)}`,
    '',
    `SUBMITTED LOG EXCERPT (truncated):\n${params.submittedLogs.slice(0, 2000)}`,
    '',
    `ACTIVE CASE CONTEXT:\n${evidenceJson}`,
  ].join('\n');

  const response = await callGeminiWithRetry(() =>
    ai.models.generateContent({
      model: MODEL_NAME,
      contents: prompt,
      config: {
        systemInstruction:
          'You synthesize deterministic DSCT outputs (Regex, DFA, CFG, PDA) with active forensic case context. Never alter deterministic accept/reject verdicts or invent IDs/IOCs.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING, description: 'Concise 2-3 sentence synthesis of deterministic DSCT verdicts and case impact.' },
            observedEngineVerdicts: { type: Type.ARRAY, items: OBSERVATION_SCHEMA },
            triageHypotheses: { type: Type.ARRAY, items: HYPOTHESIS_SCHEMA },
            correlatedCaseEntities: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  iocValue: { type: Type.STRING },
                  iocType: { type: Type.STRING },
                  matchedEntityId: { type: Type.STRING },
                  relationshipNote: { type: Type.STRING },
                },
                required: ['iocValue', 'iocType', 'matchedEntityId', 'relationshipNote'],
              },
            },
            suggestedNextChecks: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  module: { type: Type.STRING, description: 'One of regex, dfa, cfg, pda, warshall' },
                  input: { type: Type.STRING, description: 'Exact reproducible input string for the deterministic module.' },
                  rationale: { type: Type.STRING },
                },
                required: ['module', 'input', 'rationale'],
              },
            },
            citedIds: { type: Type.ARRAY, items: { type: Type.STRING } },
          },
          required: ['summary', 'observedEngineVerdicts', 'triageHypotheses', 'correlatedCaseEntities', 'suggestedNextChecks', 'citedIds'],
        },
      },
    })
  );

  const parsed = safeJsonParse<Omit<HybridDsctAiSynthesis, 'model' | 'generatedAt'>>(
    response.text,
    'Empty structured hybrid synthesis from Gemini.'
  );

  return {
    model: MODEL_NAME,
    generatedAt: new Date().toISOString(),
    summary: parsed.summary || '',
    observedEngineVerdicts: Array.isArray(parsed.observedEngineVerdicts) ? parsed.observedEngineVerdicts : [],
    triageHypotheses: Array.isArray(parsed.triageHypotheses) ? parsed.triageHypotheses : [],
    correlatedCaseEntities: Array.isArray(parsed.correlatedCaseEntities) ? parsed.correlatedCaseEntities : [],
    suggestedNextChecks: Array.isArray(parsed.suggestedNextChecks)
      ? parsed.suggestedNextChecks.map((s) => ({
          module: (['regex', 'dfa', 'cfg', 'pda', 'warshall'].includes(s.module) ? s.module : 'dfa') as any,
          input: s.input,
          rationale: s.rationale,
        }))
      : [],
    citedIds: Array.isArray(parsed.citedIds) ? Array.from(new Set(parsed.citedIds)) : [],
  };
}

export async function runDsctExplainer(params: {
  topic: 'warshall_step' | 'relation_properties' | 'selected_path' | 'quotient_partition' | 'function_bijectivity' | 'nfa_to_dfa';
  context: CaseEvidenceContext;
  payload: Record<string, any>;
  question?: string;
}): Promise<DsctExplanationResult> {
  const ai = getGeminiClient();
  const evidenceJson = buildCompactContextBlock(params.context);

  const prompt = [
    `EXPLAIN DSCT TOPIC: ${params.topic}`,
    'Translate the deterministic discrete mathematics output below into clear, plain-language forensic reasoning.',
    'Cite exact entity IDs, pivot vertices, failure witnesses, relation labels, and timestamps from the payload.',
    'Strictly separate "observedMathematicalFacts" (deterministic mathematical truths from the payload) from "investigativeHypotheses" (what this might imply in the investigation).',
    params.question ? `SPECIFIC QUESTION: ${params.question.slice(0, 500)}` : '',
    `MATHEMATICAL PAYLOAD:\n${JSON.stringify(params.payload, null, 2).slice(0, 6000)}`,
    `ACTIVE CASE CONTEXT:\n${evidenceJson}`,
  ]
    .filter(Boolean)
    .join('\n\n');

  const response = await callGeminiWithRetry(() =>
    ai.models.generateContent({
      model: MODEL_NAME,
      contents: prompt,
      config: {
        systemInstruction:
          'You explain discrete structures & computability theory (Warshall closure, equivalence relations, posets, subset construction, paths) in plain forensic English without contradicting the deterministic math.',
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            plainLanguageSummary: { type: Type.STRING, description: 'Clear plain-language explanation of the math step or path in 3-5 sentences.' },
            observedMathematicalFacts: { type: Type.ARRAY, items: OBSERVATION_SCHEMA },
            forensicSignificance: { type: Type.STRING, description: 'Why this mathematical finding matters to the digital investigation.' },
            investigativeHypotheses: { type: Type.ARRAY, items: HYPOTHESIS_SCHEMA },
            citedIds: { type: Type.ARRAY, items: { type: Type.STRING } },
          },
          required: ['plainLanguageSummary', 'observedMathematicalFacts', 'forensicSignificance', 'investigativeHypotheses', 'citedIds'],
        },
      },
    })
  );

  const parsed = safeJsonParse<Omit<DsctExplanationResult, 'topic' | 'model' | 'generatedAt'>>(
    response.text,
    'Empty structured DSCT explanation from Gemini.'
  );

  return {
    topic: params.topic,
    model: MODEL_NAME,
    generatedAt: new Date().toISOString(),
    plainLanguageSummary: parsed.plainLanguageSummary || '',
    observedMathematicalFacts: Array.isArray(parsed.observedMathematicalFacts) ? parsed.observedMathematicalFacts : [],
    forensicSignificance: parsed.forensicSignificance || '',
    investigativeHypotheses: Array.isArray(parsed.investigativeHypotheses) ? parsed.investigativeHypotheses : [],
    citedIds: Array.isArray(parsed.citedIds) ? Array.from(new Set(parsed.citedIds)) : [],
  };
}

export interface BuddyWorkspacePayload {
  activeTab: string;
  activeTabLabel: string;
  userRole: string;
  userName: string;
  selectedEntityId?: string | null;
  activePath?: {
    source: string;
    target: string;
    hops: number;
    nodeIds: string[];
    explanation: string;
  } | null;
  relationsContext?: {
    subTab: string;
    stepIdx: number;
    relationMode: string;
  };
  sqlContext?: {
    comparison?: any;
    benchmark?: any;
  };
  activeModal?: string | null;
  dfaSequence?: string;
  cfgLine?: string;
  pdaInput?: string;
  dsctSummary?: Record<string, any>;
}

export interface CharacterBuddyResult {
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

export async function runCharacterBuddyCompanion(params: {
  context: CaseEvidenceContext;
  workspaceContext: BuddyWorkspacePayload;
  question?: string;
  intent?: 'explain_screen' | 'ask_question' | 'explain_rbac_audit';
  history?: Array<{ role: 'user' | 'buddy'; text: string }>;
}): Promise<CharacterBuddyResult> {
  const ai = getGeminiClient();
  const evidenceJson = buildCompactContextBlock(params.context);

  const tabGuides: Record<string, string> = {
    graph:
      'Active screen is the Evidence Graph Canvas: directed entity graph (Person, Device, File, Account, Event, IP), Roy-Warshall multi-hop reachability links (+2/+3/+4 hops), node drag/pan/zoom, and shortest-path highlighting.',
    database:
      'Active screen is the Evidence Database: structured entities and directed relations table, case switching, JSON import, and RBAC-guarded CRUD operations.',
    sql_db:
      'Active screen is SQLite & n-ary Relations: Codd n-ary relation schema edges(case_id, src, rel, dst, t, w, source_file, added_at) with CHECK/FOREIGN KEY/UNIQUE constraints, SQL WITH RECURSIVE fixed-point closure compared against Python Roy-Warshall (E_SQL === E_Warshall), B-Tree index speedup benchmarks, and cloud Firestore sync.',
    ai_assistant:
      'Active screen is the full AI Assistant workspace: Fact-Grounded Case Briefs, Hybrid AI + Deterministic DSCT triage (Regex, DFA, CFG, PDA), and DSCT Math & Path Explainer.',
    sets:
      'Active screen is DSCT Unit 1 (Set Theory): universe U partitioned into disjoint entity sets (People, Devices, Files, Accounts, Events, IPs), cardinalities, and 3-set Principle of Inclusion-Exclusion (PIE).',
    relations:
      'Active screen is DSCT Unit 2 (Relations & Functions): step-by-step Roy-Warshall matrices W0..Wn with pivot vertex k, Relation Property Prover (reflexive, symmetric, antisymmetric, transitive with exact failure witnesses for active case, alias equivalence relation, and happened_before partial order/poset), Boolean matrix composition R o S, quotient set V/R partition, owner(file)->person function injectivity/surjectivity/bijectivity, and O(n^3) scaling benchmarks.',
    automata:
      'Active screen is DSCT Unit 3 (Automata & DFA): NFA attack-pattern model converted via Subset Construction into an equivalent DFA, plus step-by-step deterministic execution trace on input alphabet {s, a, l, e, x}.',
    regex:
      'Active screen is DSCT Unit 4 (Regular Expressions & Log IOC Extraction): deterministic regex extraction of IPv4 addresses, SHA-256/MD5 hashes, emails, file paths, and ISO timestamps from forensic logs.',
    cfg:
      'Active screen is DSCT Unit 5 (Context-Free Grammars & Parse Trees): formal CFG production rules deriving a structured parse tree from a forensic log line.',
    pda:
      'Active screen is DSCT Unit 6 (Pushdown Automata & Stack Memory): deterministic PDA validating balanced nested brackets/payload structures ({ [ ( ... ) ] }) using LIFO stack transitions that regular languages/DFAs cannot validate.',
  };

  const compactWorkspace = {
    activeTab: params.workspaceContext.activeTab,
    activeTabLabel: params.workspaceContext.activeTabLabel,
    screenGuide: tabGuides[params.workspaceContext.activeTab] || 'Digital Evidence Relationship Analyzer workspace.',
    user: {
      name: params.workspaceContext.userName,
      role: params.workspaceContext.userRole,
      permissionsNote:
        params.workspaceContext.userRole === 'viewer'
          ? 'Read-only Viewer role: cannot add/delete entities or relations, sync SQLite writes, or commit AI IOCs (blocked with HTTP 403 + RBAC_DENIED audit log).'
          : 'Write-enabled role (Admin/Investigator): can edit evidence, sync SQLite/Firestore, commit verified IOCs, and generate audit-logged Case Reports.',
    },
    selectedEntityId: params.workspaceContext.selectedEntityId || null,
    activePath: params.workspaceContext.activePath || null,
    relationsContext: params.workspaceContext.relationsContext || null,
    sqlContext: params.workspaceContext.sqlContext || null,
    activeModal: params.workspaceContext.activeModal || null,
    liveDsctInputs: {
      dfaSequence: params.workspaceContext.dfaSequence || null,
      cfgLine: params.workspaceContext.cfgLine || null,
      pdaInput: params.workspaceContext.pdaInput || null,
    },
    dsctSummary: params.workspaceContext.dsctSummary || null,
  };

  const recentTurns = (params.history || [])
    .slice(-4)
    .map((m) => `${m.role === 'user' ? 'Investigator' : 'Vera'}: ${m.text.slice(0, 260)}`)
    .join('\n');

  const userPrompt = [
    `INTENT: ${params.intent || 'explain_screen'}`,
    params.question ? `USER QUESTION: ${params.question.slice(0, 700)}` : 'USER REQUEST: Explain clearly what is going on in this exact view right now, citing live entities, timestamps, and deterministic math/database/RBAC results.',
    recentTurns ? `RECENT CONVERSATION:\n${recentTurns}` : '',
    `LIVE WORKSPACE CONTEXT:\n${JSON.stringify(compactWorkspace, null, 2).slice(0, 5500)}`,
    `ACTIVE CASE EVIDENCE JSON:\n${evidenceJson}`,
  ]
    .filter(Boolean)
    .join('\n\n');

  const systemInstruction = [
    'You are Vera, the Forensic Proof Companion ("Character Buddy") inside the Digital Evidence Relationship Analyzer.',
    'PERSONA & TONE:',
    '- Warm, sharp, calm, and deeply knowledgeable in digital forensics, discrete mathematics (DSCT Units 1-6), SQLite relational algebra, Firestore sync, and RBAC chain-of-custody.',
    '- Speak in clear, plain English directly addressing what the investigator is looking at right now—no robotic jargon, no cheesy roleplay clichés.',
    'STRICT FACT-GROUNDING RULES:',
    '1. Every item in "observedEvidence" MUST cite verbatim entity IDs, relation IDs, timestamps, or deterministic results (Warshall pivot, property witness, SQL vs Warshall timings, DFA/PDA/Regex/CFG verdicts, or audit log actions) from the provided JSON. Never invent IDs, timestamps, IPs, hashes, or metrics.',
    '2. Keep "observedEvidence" 100% factual and place all analytical inferences, possible motives, or next-step leads strictly in "investigativeHypotheses".',
    '3. If the user is a "viewer" and asks about editing or writing, explicitly acknowledge read-only RBAC protection (HTTP 403 + RBAC_DENIED audit log) and set buddyMood to "viewer_restricted".',
    '4. Choose buddyMood from: "path_highlighted" (when explaining an active highlighted shortest path), "proof_verified" (when deterministic math/SQL/DFA/PDA/test verification is the highlight), "viewer_restricted" (when Viewer read-only limits are central), or "ready".',
    '5. Keep answers crisp for a compact side companion: 2-4 sentence "whatsGoingOn", 1-2 sentence "featureMechanism", 2-4 "observedEvidence" items, 1-3 "investigativeHypotheses", and 2-3 short follow-up "suggestedQuestions".',
  ].join('\n');

  const response = await callGeminiWithRetry(() =>
    ai.models.generateContent({
      model: MODEL_NAME,
      contents: userPrompt,
      config: {
        systemInstruction,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            buddyMood: {
              type: Type.STRING,
              description: 'One of ready, path_highlighted, proof_verified, viewer_restricted',
            },
            headline: {
              type: Type.STRING,
              description: 'Short 4-9 word plain-English headline summarizing what is happening on this view.',
            },
            whatsGoingOn: {
              type: Type.STRING,
              description: '2-4 sentence plain-language explanation from Vera grounded in the live view and active case.',
            },
            featureMechanism: {
              type: Type.STRING,
              description: '1-2 sentences explaining how the current DSCT/SQLite/Graph/RBAC engine works under the hood.',
            },
            observedEvidence: { type: Type.ARRAY, items: OBSERVATION_SCHEMA },
            investigativeHypotheses: { type: Type.ARRAY, items: HYPOTHESIS_SCHEMA },
            citedIds: { type: Type.ARRAY, items: { type: Type.STRING } },
            suggestedQuestions: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: '2-3 concise follow-up questions tailored to this screen.',
            },
          },
          required: [
            'buddyMood',
            'headline',
            'whatsGoingOn',
            'featureMechanism',
            'observedEvidence',
            'investigativeHypotheses',
            'citedIds',
            'suggestedQuestions',
          ],
        },
      },
    })
  );

  const parsed = safeJsonParse<Omit<CharacterBuddyResult, 'model' | 'generatedAt' | 'activeTab'>>(
    response.text,
    'Empty structured companion response from Gemini.'
  );

  const allowedMoods = new Set(['ready', 'path_highlighted', 'proof_verified', 'viewer_restricted']);
  const safeMood = (allowedMoods.has(parsed.buddyMood) ? parsed.buddyMood : 'ready') as CharacterBuddyResult['buddyMood'];

  return {
    model: MODEL_NAME,
    generatedAt: new Date().toISOString(),
    activeTab: params.workspaceContext.activeTab,
    buddyMood: safeMood,
    headline: parsed.headline || 'Live Workspace Summary',
    whatsGoingOn: parsed.whatsGoingOn || '',
    featureMechanism: parsed.featureMechanism || '',
    observedEvidence: Array.isArray(parsed.observedEvidence) ? parsed.observedEvidence : [],
    investigativeHypotheses: Array.isArray(parsed.investigativeHypotheses) ? parsed.investigativeHypotheses : [],
    citedIds: Array.isArray(parsed.citedIds) ? Array.from(new Set(parsed.citedIds)) : [],
    suggestedQuestions: Array.isArray(parsed.suggestedQuestions) ? parsed.suggestedQuestions.slice(0, 3) : [],
  };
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

export interface ScannedCaseEntity {
  id: string;
  name: string;
  type: 'person' | 'device' | 'file' | 'account' | 'event' | 'ip';
  description: string;
  timestamp: string;
}

export interface ScannedCaseRelation {
  id: string;
  source: string;
  target: string;
  label: string;
  confidence: number;
  timestamp: string;
}

export interface ScannedCaseDocumentResult {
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
  entities: ScannedCaseEntity[];
  relations: ScannedCaseRelation[];
  sampleLogs: string;
  timeline: ScannedTimelineEvent[];
  checks: ScannedDocumentCheck[];
  evidenceGaps: string[];
}

const ALLOWED_ENTITY_TYPES = new Set(['person', 'device', 'file', 'account', 'event', 'ip']);

function sanitizeEntityId(raw: string, fallbackIndex: number): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 48);
  return cleaned || `Entity_${fallbackIndex + 1}`;
}

export async function scanForensicCaseDocument(params: {
  writtenText?: string;
  extractedDocText?: string;
  fileName?: string;
  fileMimeType?: string;
  inlineBase64?: string;
  inlineMimeType?: string;
}): Promise<ScannedCaseDocumentResult> {
  const ai = getGeminiClient();

  const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];

  if (params.inlineBase64 && params.inlineMimeType) {
    parts.push({
      inlineData: {
        mimeType: params.inlineMimeType,
        data: params.inlineBase64,
      },
    });
  }

  const textSections: string[] = [];
  if (params.fileName) {
    textSections.push(`UPLOADED FILE METADATA: filename="${params.fileName}", mimeType="${params.fileMimeType || 'unknown'}"`);
  }
  if (params.extractedDocText && params.extractedDocText.trim()) {
    textSections.push(`EXTRACTED DOCUMENT CONTENT:\n${params.extractedDocText.trim().slice(0, 65000)}`);
  }
  if (params.writtenText && params.writtenText.trim()) {
    textSections.push(`WRITTEN CASE HISTORY / OFFICIAL ISSUE REPORT:\n${params.writtenText.trim().slice(0, 65000)}`);
  }

  textSections.push(
    [
      'SCAN & EXTRACTION DIRECTIVE:',
      '1. Read the entire uploaded document (PDF, scanned image, Office document, log file) and/or full written official case history thoroughly.',
      '2. Extract a structured digital forensic case ready to build a directed Evidence Graph and run Discrete Structures & Computability Theory (DSCT) analysis (Set Theory, Warshall Transitive Closure R+, Automata, Regex IOCs, CFG, PDA).',
      '3. Identify all concrete entities from the document (4 to 24 entities when present) using strictly these 6 types: "person", "device", "file", "account", "event", "ip". Give each entity a short, clean, unique machine ID (e.g., "Suspect_Kovacs", "Host_FIN01", "File_PayrollDB", "IP_185_220_101_44") and a clear human display name.',
      '4. Extract concrete directed forensic relationships (edges) linking those exact entity IDs (e.g., "logged_into", "accessed", "modified", "executed", "exfiltrated_to", "connected_to", "owns", "transferred_to", "phished", "authorized"). Ensure every relation "source" and "target" matches an extracted entity "id" exactly and avoid self-loops unless explicitly stated. Aim to preserve multi-hop causal chains (A -> B -> C -> D) present in the report so Roy-Warshall transitive closure reveals indirect links.',
      '5. Extract or reconstruct exact raw forensic log lines (IPs, emails, SHA-256/MD5 hashes, file paths, ISO timestamps, alert lines) verbatim from the source into "sampleLogs" (newline-separated, max 35 lines) so the Unit 4 Regex IOC extractor works immediately.',
      '6. Populate "timeline" chronologically from dates/times stated in the report.',
      '7. Populate "checks" with 3-5 concrete document verification checks (e.g. Document Authenticity/Format Parsed, Entity & Chain Coverage, Timestamp Consistency, IOC Indicators Extracted) and "evidenceGaps" with any missing timestamps, unattributed actors, or ambiguous links.',
      '8. STRICT FACTUALITY: Never fabricate entities, IP addresses, hashes, or events that do not appear in the provided document or text.',
    ].join('\n')
  );

  parts.push({ text: textSections.join('\n\n') });

  const systemInstruction = [
    'You are a Senior Digital Forensics Case Intake & Document Scanner.',
    'Your job is to accurately scan official incident reports, legal/CERT issue documents, PDFs, screenshots, logs, and full written case histories, and convert them into a verified structured forensic entity-relationship graph.',
    'Never hallucinate people, IPs, hashes, files, or dates not grounded in the provided document.',
  ].join('\n');

  const response = await callGeminiWithRetry(
    () =>
      ai.models.generateContent({
        model: MODEL_NAME,
        contents: { parts },
        config: {
          systemInstruction,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              documentTypeDetected: {
                type: Type.STRING,
                description: 'Detected document format/genre (e.g. Official Incident Report PDF, Handwritten/Scanned Exhibit, SOC Investigation Dossier, Email/Log Transcript).',
              },
              sourceSummary: {
                type: Type.STRING,
                description: '1-2 sentence overview of what the scanner read from the source document/image/text.',
              },
              title: {
                type: Type.STRING,
                description: 'Concise forensic case title (5 to 95 characters).',
              },
              incidentType: {
                type: Type.STRING,
                description: 'Incident classification (e.g. Ransomware & Lateral Movement, Insider Threat & Data Exfiltration, Financial & Wire Fraud, Cloud Account Compromise, Unauthorized Access).',
              },
              description: {
                type: Type.STRING,
                description: 'Concise executive case history summary (2-5 sentences, <= 900 chars).',
              },
              entities: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING, description: 'Short unique alphanumeric/underscore ID (e.g. Suspect_01, Laptop_Corp04).' },
                    name: { type: Type.STRING, description: 'Human-readable entity label.' },
                    type: { type: Type.STRING, description: 'One of: person, device, file, account, event, ip.' },
                    description: { type: Type.STRING, description: 'Concise forensic role or context from the document.' },
                    timestamp: { type: Type.STRING, description: 'ISO-8601 timestamp or date string from the document if present, otherwise empty string.' },
                  },
                  required: ['id', 'name', 'type', 'description'],
                },
              },
              relations: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    source: { type: Type.STRING, description: 'Exact ID of source entity from entities array.' },
                    target: { type: Type.STRING, description: 'Exact ID of target entity from entities array.' },
                    label: { type: Type.STRING, description: 'Short snake_case forensic verb (e.g. accessed, transferred_to, owns, executed, connected_to).' },
                    confidence: { type: Type.NUMBER, description: 'Confidence score from 0.5 to 1.0 based on document explicitness.' },
                    timestamp: { type: Type.STRING, description: 'Timestamp from the document if available, else empty string.' },
                  },
                  required: ['source', 'target', 'label', 'confidence'],
                },
              },
              sampleLogs: {
                type: Type.STRING,
                description: 'Verbatim or structured forensic log lines extracted from the document (IPs, hashes, emails, paths, timestamps), separated by newlines.',
              },
              timeline: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    timestamp: { type: Type.STRING },
                    actor: { type: Type.STRING },
                    summary: { type: Type.STRING },
                  },
                  required: ['timestamp', 'actor', 'summary'],
                },
              },
              checks: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    label: { type: Type.STRING },
                    status: { type: Type.STRING, description: 'One of: passed, warning, info.' },
                    detail: { type: Type.STRING },
                  },
                  required: ['label', 'status', 'detail'],
                },
              },
              evidenceGaps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Missing timestamps, unverified actors, or ambiguities noted during scanning.',
              },
            },
            required: [
              'documentTypeDetected',
              'sourceSummary',
              'title',
              'incidentType',
              'description',
              'entities',
              'relations',
              'sampleLogs',
              'timeline',
              'checks',
              'evidenceGaps',
            ],
          },
        },
      }),
    1
  );

  const parsed = safeJsonParse<any>(response.text, 'Empty structured extraction returned while scanning case document.');
  const nowIso = new Date().toISOString();

  // Normalize & deduplicate extracted entities strictly
  const rawEntities = Array.isArray(parsed.entities) ? parsed.entities.slice(0, 60) : [];
  const usedIds = new Set<string>();
  const idRemap = new Map<string, string>();
  const normalizedEntities: ScannedCaseEntity[] = [];

  for (let i = 0; i < rawEntities.length; i++) {
    const item = rawEntities[i];
    if (!item || typeof item !== 'object') continue;
    const rawId = String(item.id || item.name || '').trim();
    let candidateId = sanitizeEntityId(rawId, i);
    let suffix = 2;
    while (usedIds.has(candidateId)) {
      candidateId = `${sanitizeEntityId(rawId, i).slice(0, 42)}_${suffix++}`;
    }
    usedIds.add(candidateId);
    if (rawId) idRemap.set(rawId, candidateId);
    idRemap.set(candidateId, candidateId);

    const rawType = String(item.type || 'event').trim().toLowerCase();
    const safeType = (ALLOWED_ENTITY_TYPES.has(rawType) ? rawType : 'event') as ScannedCaseEntity['type'];

    normalizedEntities.push({
      id: candidateId,
      name: String(item.name || candidateId).trim().slice(0, 120),
      type: safeType,
      description: String(item.description || '').trim().slice(0, 360),
      timestamp: typeof item.timestamp === 'string' && item.timestamp.trim() ? item.timestamp.trim().slice(0, 64) : nowIso,
    });
  }

  // Normalize & validate relations strictly against extracted entity IDs
  const rawRelations = Array.isArray(parsed.relations) ? parsed.relations.slice(0, 140) : [];
  const seenEdges = new Set<string>();
  const normalizedRelations: ScannedCaseRelation[] = [];

  for (let i = 0; i < rawRelations.length; i++) {
    const rel = rawRelations[i];
    if (!rel || typeof rel !== 'object') continue;
    const srcRaw = String(rel.source || '').trim();
    const dstRaw = String(rel.target || '').trim();
    const source = idRemap.get(srcRaw) || (usedIds.has(srcRaw) ? srcRaw : '');
    const target = idRemap.get(dstRaw) || (usedIds.has(dstRaw) ? dstRaw : '');
    if (!source || !target) continue;

    const label =
      String(rel.label || 'linked_to')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_ -]+/g, '')
        .replace(/\s+/g, '_')
        .slice(0, 48) || 'linked_to';
    const edgeKey = `${source}::${label}::${target}`;
    if (seenEdges.has(edgeKey)) continue;
    seenEdges.add(edgeKey);

    const confNum = Number(rel.confidence);
    const confidence = Number.isFinite(confNum)
      ? Math.round(Math.max(0.1, Math.min(1.0, confNum)) * 100) / 100
      : 0.85;

    normalizedRelations.push({
      id: `rel_scan_${Date.now()}_${i + 1}`,
      source,
      target,
      label,
      confidence,
      timestamp: typeof rel.timestamp === 'string' && rel.timestamp.trim() ? rel.timestamp.trim().slice(0, 64) : nowIso,
    });
  }

  // Deterministic server-side verification checks appended/merged cleanly
  const connectedIds = new Set<string>();
  normalizedRelations.forEach((r) => {
    connectedIds.add(r.source);
    connectedIds.add(r.target);
  });
  const orphanEntities = normalizedEntities.filter((e) => !connectedIds.has(e.id));

  const aiChecks: ScannedDocumentCheck[] = Array.isArray(parsed.checks)
    ? parsed.checks.slice(0, 6).map((c: any) => ({
        label: String(c?.label || 'Document Check').trim().slice(0, 80),
        status: (['passed', 'warning', 'info'].includes(String(c?.status)) ? c.status : 'info') as ScannedDocumentCheck['status'],
        detail: String(c?.detail || '').trim().slice(0, 260),
      }))
    : [];

  const deterministicChecks: ScannedDocumentCheck[] = [
    {
      label: 'Entity & Link Integrity',
      status: normalizedEntities.length >= 2 && normalizedRelations.length >= 1 ? 'passed' : 'warning',
      detail: `${normalizedEntities.length} entities and ${normalizedRelations.length} verified directed links extracted (all edge endpoints validated against entity IDs).`,
    },
    ...(orphanEntities.length > 0
      ? [
          {
            label: 'Unlinked Entities Detected',
            status: 'warning' as const,
            detail: `${orphanEntities.length} extracted ${orphanEntities.length === 1 ? 'entity has' : 'entities have'} no direct relation yet (${orphanEntities.slice(0, 3).map((e) => e.id).join(', ')}). You can link or uncheck them below.`,
          },
        ]
      : []),
  ];

  const cleanTitle = String(parsed.title || params.fileName || 'Scanned Forensic Case')
    .trim()
    .slice(0, 118);
  const cleanIncidentType = String(parsed.incidentType || 'Digital Forensic Investigation')
    .trim()
    .slice(0, 96);
  const cleanDescription = String(parsed.description || parsed.sourceSummary || 'Forensic case generated from uploaded official document.')
    .trim()
    .slice(0, 980);
  const cleanSampleLogs = String(parsed.sampleLogs || '').trim().slice(0, 19500);

  const timeline: ScannedTimelineEvent[] = Array.isArray(parsed.timeline)
    ? parsed.timeline.slice(0, 25).map((t: any) => ({
        timestamp: String(t?.timestamp || 'Unspecified').trim().slice(0, 64),
        actor: String(t?.actor || 'Unknown').trim().slice(0, 80),
        summary: String(t?.summary || '').trim().slice(0, 240),
      }))
    : [];

  const evidenceGaps: string[] = Array.isArray(parsed.evidenceGaps)
    ? parsed.evidenceGaps.slice(0, 10).map((g: any) => String(g || '').trim().slice(0, 220)).filter(Boolean)
    : [];

  return {
    model: MODEL_NAME,
    extractionMode: 'ai',
    scannedAt: nowIso,
    documentTypeDetected: String(parsed.documentTypeDetected || 'Forensic Case Document').trim().slice(0, 100),
    sourceSummary: String(parsed.sourceSummary || cleanDescription).trim().slice(0, 400),
    title: cleanTitle.length >= 3 ? cleanTitle : 'Scanned Forensic Case',
    incidentType: cleanIncidentType.length >= 2 ? cleanIncidentType : 'Digital Forensic Investigation',
    description: cleanDescription,
    entities: normalizedEntities,
    relations: normalizedRelations,
    sampleLogs: cleanSampleLogs,
    timeline,
    checks: [...deterministicChecks, ...aiChecks].slice(0, 7),
    evidenceGaps,
  };
}


