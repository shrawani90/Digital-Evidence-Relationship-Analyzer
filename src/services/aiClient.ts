import {
  AiErrorPayload,
  CaseStudy,
  DSCTAnalysisResponse,
  DsctExplanationResult,
  EvidenceEntity,
  EvidenceRelation,
  FactGroundedInvestigationResult,
  HybridDsctAiSynthesis,
  AuditLogEntry,
  User,
  BuddyWorkspaceContext,
  BuddyResponseResult,
} from '../types';
import { getStoredToken, handleSessionExpired, verifyCurrentSession } from './authService';

export interface AiAuditStamp {
  action: string;
  actorName: string;
  actorRole: string;
  recordedAt: string;
}

export interface AiInvestigateApiResponse {
  status: 'success' | 'error';
  result?: FactGroundedInvestigationResult;
  error?: AiErrorPayload;
  audit?: AiAuditStamp;
}

export interface AiHybridApiResponse {
  status: 'success' | 'partial' | 'error';
  deterministic?: DSCTAnalysisResponse;
  ai?: HybridDsctAiSynthesis | null;
  aiError?: AiErrorPayload | null;
  audit?: AiAuditStamp;
  message?: string;
}

export interface AiExplainDsctApiResponse {
  status: 'success' | 'error';
  result?: DsctExplanationResult;
  error?: AiErrorPayload;
  audit?: AiAuditStamp;
}

export interface CommitIocApiResponse {
  status: 'success' | 'error';
  message?: string;
  entity?: EvidenceEntity;
  audit?: AiAuditStamp;
  forbidden?: boolean;
}

export interface CharacterBuddyApiResponse {
  status: 'success' | 'error';
  result?: BuddyResponseResult;
  error?: AiErrorPayload;
  audit?: AiAuditStamp;
}

function buildAuthHeaders(_currentUser?: User): Record<string, string> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

export function buildCaseEvidenceContext(params: {
  activeCase: CaseStudy;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  dsctData: DSCTAnalysisResponse | null;
  auditLogs?: AuditLogEntry[];
}) {
  return {
    caseId: params.activeCase.id,
    caseTitle: params.activeCase.title,
    incidentType: params.activeCase.incidentType,
    caseDescription: params.activeCase.description,
    entities: params.entities.map((e) => ({
      id: e.id,
      name: e.name,
      type: e.type,
      description: e.description,
      timestamp: e.timestamp,
    })),
    relations: params.relations.map((r) => ({
      id: r.id,
      source: r.source,
      target: r.target,
      label: r.label,
      timestamp: r.timestamp,
      confidence: r.confidence,
    })),
    indirectPaths: params.dsctData?.relations_and_closure?.indirect_connections || [],
    regexIocs: params.dsctData?.regex_analysis
      ? Object.fromEntries(
          Object.entries(params.dsctData.regex_analysis).map(([k, v]) => [
            k,
            { name: v.name, matches: v.matches, count: v.count },
          ])
        )
      : undefined,
    auditLogs: (params.auditLogs || []).slice(0, 15),
  };
}

export async function requestFactGroundedInvestigation(params: {
  mode: 'case_summary' | 'path_explanation' | 'anomaly_hypotheses' | 'custom_question';
  context: ReturnType<typeof buildCaseEvidenceContext>;
  question?: string;
  selectedPath?: { source: string; target: string; hops: number; path: string[]; edgeLabels?: string[] };
  currentUser?: User;
  auditActionOverride?: string;
}): Promise<AiInvestigateApiResponse> {
  try {
    const res = await fetch('/api/ai/investigate', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildAuthHeaders(params.currentUser),
      body: JSON.stringify({
        mode: params.mode,
        context: params.context,
        question: params.question,
        selectedPath: params.selectedPath,
        auditActionOverride: params.auditActionOverride,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        status: 'error',
        error: data.error || {
          code: res.status === 429 ? 'RATE_LIMITED' : 'MODEL_ERROR',
          message: data.message || `Request failed with HTTP ${res.status}`,
          retryable: res.status >= 500 || res.status === 429,
        },
        audit: data.audit,
      };
    }
    return data;
  } catch (err: any) {
    return {
      status: 'error',
      error: {
        code: 'NETWORK_ERROR',
        message: err?.message || 'Unable to reach AI investigation server.',
        retryable: true,
      },
    };
  }
}

export async function requestHybridDsctAnalysis(params: {
  context: ReturnType<typeof buildCaseEvidenceContext>;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  logsText: string;
  dfaSequence: string;
  cfgLine: string;
  pdaInput: string;
  currentUser?: User;
}): Promise<AiHybridApiResponse> {
  try {
    const res = await fetch('/api/ai/hybrid-analyze', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildAuthHeaders(params.currentUser),
      body: JSON.stringify({
        context: params.context,
        entities: params.entities,
        relations: params.relations,
        logs_text: params.logsText,
        dfa_sequence: params.dfaSequence,
        cfg_line: params.cfgLine,
        pda_input: params.pdaInput,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        status: 'error',
        message: data.message || `Hybrid analysis failed (HTTP ${res.status})`,
        aiError: data.aiError || {
          code: 'MODEL_ERROR',
          message: data.message || 'Hybrid analysis failed.',
          retryable: true,
        },
      };
    }
    return data;
  } catch (err: any) {
    return {
      status: 'error',
      message: err?.message || 'Network failure during hybrid DSCT analysis.',
      aiError: {
        code: 'NETWORK_ERROR',
        message: err?.message || 'Network failure during hybrid DSCT analysis.',
        retryable: true,
      },
    };
  }
}

export async function requestDsctExplanation(params: {
  topic: 'warshall_step' | 'relation_properties' | 'selected_path' | 'quotient_partition' | 'function_bijectivity' | 'nfa_to_dfa';
  context: ReturnType<typeof buildCaseEvidenceContext>;
  payload: Record<string, any>;
  question?: string;
  currentUser?: User;
}): Promise<AiExplainDsctApiResponse> {
  try {
    const res = await fetch('/api/ai/explain-dsct', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildAuthHeaders(params.currentUser),
      body: JSON.stringify({
        topic: params.topic,
        context: params.context,
        payload: params.payload,
        question: params.question,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        status: 'error',
        error: data.error || {
          code: res.status === 429 ? 'RATE_LIMITED' : 'MODEL_ERROR',
          message: data.message || `DSCT explanation failed with HTTP ${res.status}`,
          retryable: res.status >= 500 || res.status === 429,
        },
        audit: data.audit,
      };
    }
    return data;
  } catch (err: any) {
    return {
      status: 'error',
      error: {
        code: 'NETWORK_ERROR',
        message: err?.message || 'Unable to reach AI explainer service.',
        retryable: true,
      },
    };
  }
}

export async function commitVerifiedIocEntity(params: {
  caseId: string;
  entity: EvidenceEntity;
  sourceNote: string;
  currentUser?: User;
}): Promise<CommitIocApiResponse> {
  try {
    const res = await fetch('/api/ai/commit-ioc', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildAuthHeaders(params.currentUser),
      body: JSON.stringify({
        case_id: params.caseId,
        entity: params.entity,
        source_note: params.sourceNote,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      handleSessionExpired();
      return {
        status: 'error',
        message: data.message || 'Your session has expired. Please sign in again to commit IOCs.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        status: 'error',
        forbidden: true,
        message: data.message || 'Forbidden (HTTP 403): Viewer role cannot commit entities to the case.',
        audit: data.audit,
      };
    }
    if (!res.ok) {
      return {
        status: 'error',
        message: data.message || `Failed to commit IOC (HTTP ${res.status}).`,
      };
    }
    return data;
  } catch (err: any) {
    return {
      status: 'error',
      message: err?.message || 'Network failure while committing IOC.',
    };
  }
}

export async function requestCharacterBuddy(params: {
  context: ReturnType<typeof buildCaseEvidenceContext>;
  workspaceContext: BuddyWorkspaceContext;
  question?: string;
  intent?: 'explain_screen' | 'ask_question' | 'explain_rbac_audit';
  history?: Array<{ role: 'user' | 'buddy'; text: string }>;
  currentUser?: User;
}): Promise<CharacterBuddyApiResponse> {
  try {
    const res = await fetch('/api/ai/buddy', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildAuthHeaders(params.currentUser),
      body: JSON.stringify({
        context: params.context,
        workspaceContext: params.workspaceContext,
        question: params.question,
        intent: params.intent || 'explain_screen',
        history: params.history,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        status: 'error',
        error: data.error || {
          code: res.status === 429 ? 'RATE_LIMITED' : 'MODEL_ERROR',
          message: data.message || `Companion request failed with HTTP ${res.status}`,
          retryable: res.status >= 500 || res.status === 429,
        },
        audit: data.audit,
      };
    }
    return data;
  } catch (err: any) {
    return {
      status: 'error',
      error: {
        code: 'NETWORK_ERROR',
        message: err?.message || 'Unable to reach Character Buddy server.',
        retryable: true,
      },
    };
  }
}

