import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  AiErrorPayload,
  AiExplainRequestSeed,
  CaseStudy,
  DSCTAnalysisResponse,
  DsctExplanationResult,
  EntityType,
  EvidenceEntity,
  EvidenceRelation,
  FactGroundedInvestigationResult,
  HybridDsctAiSynthesis,
  User,
} from '../types';
import {
  AiAuditStamp,
  buildCaseEvidenceContext,
  commitVerifiedIocEntity,
  requestDsctExplanation,
  requestFactGroundedInvestigation,
  requestHybridDsctAnalysis,
} from '../services/aiClient';
import { fetchAuditLogs } from '../services/authService';
import { CharacterBuddyAvatar } from './CharacterBuddyAvatar';
import {
  Sparkles,
  ShieldCheck,
  AlertTriangle,
  Cpu,
  Route,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Send,
  History,
  PlusCircle,
  ArrowRight,
  Lock,
  BookOpen,
  Layers,
  Terminal,
  FileSearch,
  FolderTree,
  Play,
} from 'lucide-react';

interface AiAssistantPanelProps {
  activeCase: CaseStudy;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  dsctData: DSCTAnalysisResponse | null;
  currentUser: User;
  logsText: string;
  dfaSequence: string;
  cfgLine: string;
  pdaInput: string;
  explainSeed: AiExplainRequestSeed | null;
  onJumpToEntity: (entityId: string) => void;
  onCommitEntity: (entity: EvidenceEntity) => void;
  onSyncDsctInputs: (opts: { logs?: string; dfaSeq?: string; cfg?: string; pda?: string }) => void;
  onOpenAudit: () => void;
  onRbacBlocked: (msg: string) => void;
}

type AssistantSubTab = 'investigate' | 'hybrid' | 'explain';
type ExplainTopic =
  | 'warshall_step'
  | 'relation_properties'
  | 'selected_path'
  | 'quotient_partition'
  | 'function_bijectivity'
  | 'nfa_to_dfa';

const ALIAS_DEMO_PROPS = {
  relation_name: 'alias (Suspect Alias Equivalence)',
  reflexive: { holds: true, witness: 'Holds: Every suspect alias is identical to itself: (Alice, Alice) ∈ R.' },
  symmetric: { holds: true, witness: 'Holds: If Alice is an alias for GhostDev, GhostDev is an alias for Alice.' },
  antisymmetric: { holds: false, witness: 'Fails Antisymmetry: Distinct pairs (Alice, GhostDev) and (GhostDev, Alice) both exist.' },
  transitive: { holds: true, witness: 'Holds: If Alice ≡ GhostDev and GhostDev ≡ LeadAdmin, then Alice ≡ LeadAdmin.' },
};

const HAPPENED_BEFORE_DEMO_PROPS = {
  relation_name: 'happened_before (Chronological Partial Order / Poset)',
  reflexive: { holds: true, witness: 'Holds: An event is contemporary with itself: (e, e) ∈ ≤.' },
  symmetric: { holds: false, witness: 'Fails Symmetry: If Event 1 preceded Event 2, Event 2 cannot precede Event 1.' },
  antisymmetric: { holds: true, witness: 'Holds: If e1 ≤ e2 and e2 ≤ e1, then e1 = e2 (strict chronological order).' },
  transitive: { holds: true, witness: 'Holds: If e1 precedes e2 and e2 precedes e3, then e1 precedes e3.' },
};

export const AiAssistantPanel: React.FC<AiAssistantPanelProps> = ({
  activeCase,
  entities,
  relations,
  dsctData,
  currentUser,
  logsText,
  dfaSequence,
  cfgLine,
  pdaInput,
  explainSeed,
  onJumpToEntity,
  onCommitEntity,
  onSyncDsctInputs,
  onOpenAudit,
  onRbacBlocked,
}) => {
  const [subTab, setSubTab] = useState<AssistantSubTab>('investigate');

  // --- Subtab 1: Fact-Grounded Investigation State ---
  const [question, setQuestion] = useState('');
  const [selectedPathIndex, setSelectedPathIndex] = useState<number>(0);
  const [customPathFocus, setCustomPathFocus] = useState<AiExplainRequestSeed['selectedPath'] | null>(null);
  const [investigateLoading, setInvestigateLoading] = useState(false);
  const [investigateResult, setInvestigateResult] = useState<FactGroundedInvestigationResult | null>(null);
  const [investigateError, setInvestigateError] = useState<AiErrorPayload | null>(null);
  const [lastInvestigateMode, setLastInvestigateMode] = useState<
    'case_summary' | 'path_explanation' | 'anomaly_hypotheses' | 'custom_question'
  >('case_summary');

  // --- Subtab 2: Hybrid Deterministic DSCT + AI State ---
  const [hybridLogs, setHybridLogs] = useState(logsText);
  const [hybridDfa, setHybridDfa] = useState(dfaSequence);
  const [hybridCfg, setHybridCfg] = useState(cfgLine);
  const [hybridPda, setHybridPda] = useState(pdaInput);
  const [hybridLoading, setHybridLoading] = useState(false);
  const [hybridDeterministic, setHybridDeterministic] = useState<DSCTAnalysisResponse | null>(null);
  const [hybridAi, setHybridAi] = useState<HybridDsctAiSynthesis | null>(null);
  const [hybridAiError, setHybridAiError] = useState<AiErrorPayload | null>(null);
  const [hybridFatalError, setHybridFatalError] = useState<string | null>(null);
  const [committedIocKeys, setCommittedIocKeys] = useState<Set<string>>(new Set());
  const [committingKey, setCommittingKey] = useState<string | null>(null);

  // --- Subtab 3: DSCT Math & Path Explainer State ---
  const [explainTopic, setExplainTopic] = useState<ExplainTopic>('warshall_step');
  const [warshallStepIdx, setWarshallStepIdx] = useState<number>(1);
  const [relationMode, setRelationMode] = useState<'case' | 'alias' | 'happened_before'>('case');
  const [explainQuestion, setExplainQuestion] = useState('');
  const [explainLoading, setExplainLoading] = useState(false);
  const [explainResult, setExplainResult] = useState<DsctExplanationResult | null>(null);
  const [explainError, setExplainError] = useState<AiErrorPayload | null>(null);

  // Shared latest audit stamp
  const [lastAudit, setLastAudit] = useState<AiAuditStamp | null>(null);

  // Keep hybrid inputs synchronized when user switches case
  useEffect(() => {
    setHybridLogs(logsText);
    setHybridDfa(dfaSequence);
    setHybridCfg(cfgLine);
    setHybridPda(pdaInput);
    setInvestigateResult(null);
    setInvestigateError(null);
    setHybridAi(null);
    setHybridDeterministic(null);
    setHybridAiError(null);
    setExplainResult(null);
    setExplainError(null);
    setCustomPathFocus(null);
  }, [activeCase.id]);

  const indirectPaths = dsctData?.relations_and_closure?.indirect_connections || [];
  const warshallSteps = dsctData?.relations_and_closure?.steps || [];
  const entityIdsSet = useMemo(() => new Set(entities.map((e) => e.id)), [entities]);

  const buildFreshContext = useCallback(async () => {
    const recentAuditLogs = await fetchAuditLogs(activeCase.id);
    return buildCaseEvidenceContext({
      activeCase,
      entities,
      relations,
      dsctData,
      auditLogs: recentAuditLogs,
    });
  }, [activeCase, entities, relations, dsctData]);

  // Execute Fact-Grounded Investigation
  const runInvestigation = useCallback(
    async (
      mode: 'case_summary' | 'path_explanation' | 'anomaly_hypotheses' | 'custom_question',
      opts?: { questionOverride?: string; pathOverride?: AiExplainRequestSeed['selectedPath'] }
    ) => {
      setLastInvestigateMode(mode);
      setInvestigateLoading(true);
      setInvestigateError(null);

      try {
        const context = await buildFreshContext();
        const chosenPath =
          opts?.pathOverride ||
          customPathFocus ||
          (indirectPaths[selectedPathIndex]
            ? {
                source: indirectPaths[selectedPathIndex].source,
                target: indirectPaths[selectedPathIndex].target,
                hops: indirectPaths[selectedPathIndex].hops,
                path: indirectPaths[selectedPathIndex].path,
              }
            : undefined);

        const res = await requestFactGroundedInvestigation({
          mode,
          context,
          question: opts?.questionOverride !== undefined ? opts.questionOverride : question,
          selectedPath: mode === 'path_explanation' ? chosenPath : undefined,
          currentUser,
        });

        if (res.audit) setLastAudit(res.audit);
        if (res.status === 'success' && res.result) {
          setInvestigateResult(res.result);
        } else {
          setInvestigateError(
            res.error || {
              code: 'MODEL_ERROR',
              message: 'Unable to complete grounded investigation.',
              retryable: true,
            }
          );
        }
      } finally {
        setInvestigateLoading(false);
      }
    },
    [buildFreshContext, customPathFocus, indirectPaths, selectedPathIndex, question, currentUser]
  );

  // Execute Hybrid Deterministic DSCT + AI Analysis
  const runHybridAnalysis = useCallback(
    async (overrides?: { logs?: string; dfa?: string; cfg?: string; pda?: string }) => {
      setHybridLoading(true);
      setHybridAiError(null);
      setHybridFatalError(null);
      const nextLogs = overrides?.logs ?? hybridLogs;
      const nextDfa = overrides?.dfa ?? hybridDfa;
      const nextCfg = overrides?.cfg ?? hybridCfg;
      const nextPda = overrides?.pda ?? hybridPda;

      try {
        const context = await buildFreshContext();
        const res = await requestHybridDsctAnalysis({
          context,
          entities,
          relations,
          logsText: nextLogs,
          dfaSequence: nextDfa,
          cfgLine: nextCfg,
          pdaInput: nextPda,
          currentUser,
        });

        if (res.audit) setLastAudit(res.audit);
        if (res.deterministic) {
          setHybridDeterministic(res.deterministic);
        }
        if (res.status === 'success' && res.ai) {
          setHybridAi(res.ai);
          setHybridAiError(null);
        } else if (res.status === 'partial') {
          setHybridAi(null);
          setHybridAiError(
            res.aiError || {
              code: 'MODEL_ERROR',
              message: 'AI synthesis unavailable; deterministic DSCT outputs succeeded.',
              retryable: true,
            }
          );
        } else {
          setHybridFatalError(res.message || 'Hybrid DSCT analysis failed.');
          if (res.aiError) setHybridAiError(res.aiError);
        }
      } finally {
        setHybridLoading(false);
      }
    },
    [buildFreshContext, entities, relations, hybridLogs, hybridDfa, hybridCfg, hybridPda, currentUser]
  );

  // Execute DSCT Math & Path Explainer
  const runExplainer = useCallback(
    async (
      topicOverride?: ExplainTopic,
      opts?: {
        stepIdx?: number;
        relMode?: 'case' | 'alias' | 'happened_before';
        pathOverride?: AiExplainRequestSeed['selectedPath'];
        qOverride?: string;
      }
    ) => {
      const targetTopic = topicOverride || explainTopic;
      setExplainLoading(true);
      setExplainError(null);

      try {
        const context = await buildFreshContext();
        let payload: Record<string, any> = {};

        if (targetTopic === 'warshall_step') {
          const idx = Math.min(Math.max(0, opts?.stepIdx ?? warshallStepIdx), Math.max(0, warshallSteps.length - 1));
          const step = warshallSteps[idx];
          payload = {
            stepIndex: idx,
            totalSteps: warshallSteps.length - 1,
            k: step?.k ?? 0,
            pivotIdx: step?.pivot_idx ?? null,
            pivotNode: step?.pivot_node ?? null,
            description: step?.description ?? 'Initial adjacency matrix W0',
            newInferences: step?.new_inferences || [],
            nodes: dsctData?.relations_and_closure?.nodes || [],
          };
        } else if (targetTopic === 'relation_properties') {
          const mode = opts?.relMode ?? relationMode;
          payload =
            mode === 'alias'
              ? ALIAS_DEMO_PROPS
              : mode === 'happened_before'
              ? HAPPENED_BEFORE_DEMO_PROPS
              : {
                  relation_name: `${activeCase.title} Direct Evidence Relation R`,
                  ...(dsctData?.relations_and_closure?.properties || {}),
                };
        } else if (targetTopic === 'selected_path') {
          const chosen =
            opts?.pathOverride ||
            customPathFocus ||
            (indirectPaths[selectedPathIndex]
              ? {
                  source: indirectPaths[selectedPathIndex].source,
                  target: indirectPaths[selectedPathIndex].target,
                  hops: indirectPaths[selectedPathIndex].hops,
                  path: indirectPaths[selectedPathIndex].path,
                }
              : { note: 'No multi-hop path selected; summarize direct relations.' });
          payload = { selectedPath: chosen };
        } else if (targetTopic === 'quotient_partition') {
          payload = { quotientSet: dsctData?.relations_and_closure?.quotient_set || [] };
        } else if (targetTopic === 'function_bijectivity') {
          payload = { functionAnalysis: dsctData?.function_analysis || {} };
        } else if (targetTopic === 'nfa_to_dfa') {
          payload = {
            subsetTable: dsctData?.nfa_to_dfa?.subset_construction_table || [],
            dfaAcceptStates: dsctData?.dfa_analysis?.formal_definition?.F || [],
          };
        }

        const res = await requestDsctExplanation({
          topic: targetTopic,
          context,
          payload,
          question: opts?.qOverride !== undefined ? opts.qOverride : explainQuestion,
          currentUser,
        });

        if (res.audit) setLastAudit(res.audit);
        if (res.status === 'success' && res.result) {
          setExplainResult(res.result);
        } else {
          setExplainError(
            res.error || {
              code: 'MODEL_ERROR',
              message: 'Unable to explain DSCT topic.',
              retryable: true,
            }
          );
        }
      } finally {
        setExplainLoading(false);
      }
    },
    [
      explainTopic,
      buildFreshContext,
      warshallStepIdx,
      warshallSteps,
      dsctData,
      relationMode,
      activeCase.title,
      customPathFocus,
      indirectPaths,
      selectedPathIndex,
      explainQuestion,
      currentUser,
    ]
  );

  // React to deep-link requests from GraphView or RelationsFunctionsView
  useEffect(() => {
    if (!explainSeed) return;
    setSubTab(explainSeed.targetSubTab);

    if (explainSeed.selectedPath) {
      setCustomPathFocus(explainSeed.selectedPath);
    }

    if (explainSeed.targetSubTab === 'explain' && explainSeed.topic) {
      setExplainTopic(explainSeed.topic);
      if (typeof explainSeed.warshallStepIdx === 'number') {
        setWarshallStepIdx(explainSeed.warshallStepIdx);
      }
      if (explainSeed.relationMode) {
        setRelationMode(explainSeed.relationMode);
      }
      void runExplainer(explainSeed.topic, {
        stepIdx: explainSeed.warshallStepIdx,
        relMode: explainSeed.relationMode,
        pathOverride: explainSeed.selectedPath,
        qOverride: explainSeed.question,
      });
    } else if (explainSeed.targetSubTab === 'investigate' && explainSeed.selectedPath) {
      void runInvestigation('path_explanation', { pathOverride: explainSeed.selectedPath });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [explainSeed?.id]);

  // Commit a deterministic Regex-extracted IOC into the active case (RBAC enforced server-side!)
  const handleCommitIoc = async (iocValue: string, categoryKey: string) => {
    const key = `${categoryKey}:${iocValue}`;
    setCommittingKey(key);

    const mappedType: EntityType =
      categoryKey === 'ipv4'
        ? 'ip'
        : categoryKey === 'emails'
        ? 'account'
        : categoryKey === 'timestamps'
        ? 'event'
        : 'file';

    const cleanId = `IOC_${categoryKey.toUpperCase()}_${iocValue.replace(/[^a-zA-Z0-9]/g, '_').slice(0, 28)}`;
    const newEntity: EvidenceEntity = {
      id: cleanId,
      name: iocValue,
      type: mappedType,
      description: `Deterministic Regex IOC (${categoryKey}) verified via Hybrid AI + DSCT Analyzer`,
      timestamp: new Date().toISOString(),
    };

    try {
      const res = await commitVerifiedIocEntity({
        caseId: activeCase.id,
        entity: newEntity,
        sourceNote: `Committed Regex IOC [${categoryKey}] ${iocValue} from Hybrid DSCT Analyzer`,
        currentUser,
      });

      if (res.audit) setLastAudit(res.audit);

      if (res.forbidden) {
        onRbacBlocked(res.message || 'Forbidden (HTTP 403): Viewer role cannot commit IOC entities.');
        return;
      }

      if (res.status === 'success' && res.entity) {
        onCommitEntity(res.entity);
        setCommittedIocKeys((prev) => new Set(prev).add(key));
      } else {
        onRbacBlocked(res.message || 'Could not commit IOC entity.');
      }
    } finally {
      setCommittingKey(null);
    }
  };

  // Render clickable citation chips
  const renderIdChip = (id: string, keyPrefix: string) => {
    const existsInCase = entityIdsSet.has(id);
    if (existsInCase) {
      return (
        <button
          key={`${keyPrefix}-${id}`}
          onClick={() => onJumpToEntity(id)}
          title={`Inspect ${id} in Evidence Graph`}
          className="px-1.5 py-0.5 rounded bg-[#121A29] hover:bg-[#1A2438] border border-[#29364D] text-indigo-300 font-mono tabular-nums text-[11px] transition-colors"
        >
          {id}
        </button>
      );
    }
    return (
      <span
        key={`${keyPrefix}-${id}`}
        className="px-1.5 py-0.5 rounded bg-[#080C14] border border-[#1C2636] text-slate-300 font-mono tabular-nums text-[11px]"
      >
        {id}
      </span>
    );
  };

  // Shared non-blocking AI error banner
  const renderErrorBanner = (error: AiErrorPayload, onRetry: () => void) => (
    <div className="p-4 rounded-xl bg-[#1A1310] border border-amber-700/50 text-amber-100 flex flex-wrap items-start justify-between gap-3">
      <div className="flex items-start gap-2.5 min-w-0 flex-1">
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs">
          <div className="font-semibold text-amber-200 flex items-center gap-2">
            <span>AI Analysis Temporarily Unavailable</span>
            <span className="font-mono text-[10px] text-amber-400/90 px-1.5 py-0.5 rounded bg-amber-950/60 border border-amber-800/50">
              {error.code}
            </span>
          </div>
          <p className="text-amber-100/80 leading-relaxed">{error.message}</p>
          <p className="text-[11px] text-slate-400">
            All deterministic Python DSCT modules (Warshall closure, Regex IOCs, DFA, CFG, PDA) remain fully operational.
          </p>
        </div>
      </div>
      {error.retryable && (
        <button
          onClick={onRetry}
          className="h-8 px-3 rounded-lg bg-[#0D131F] hover:bg-[#162033] border border-amber-700/60 text-xs font-medium text-amber-200 flex items-center gap-1.5 transition-colors shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Retry</span>
        </button>
      )}
    </div>
  );

  // Collect deterministic regex IOCs for Hybrid tab
  const activeDeterministic = hybridDeterministic || dsctData;
  const flattenedIocs = useMemo(() => {
    const out: Array<{ category: string; categoryName: string; value: string }> = [];
    const rx = activeDeterministic?.regex_analysis || {};
    Object.entries(rx).forEach(([catKey, cat]) => {
      (cat.matches || []).forEach((m) => {
        out.push({ category: catKey, categoryName: cat.name, value: m });
      });
    });
    return out;
  }, [activeDeterministic]);

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Workspace Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#1C2636]">
        <div className="flex items-start gap-3.5">
          <CharacterBuddyAvatar
            state={
              investigateLoading || hybridLoading || explainLoading
                ? 'analyzing'
                : investigateError || hybridAiError || explainError
                ? 'fallback'
                : currentUser.role === 'viewer'
                ? 'viewer_restricted'
                : investigateResult || hybridAi || explainResult
                ? 'proof_verified'
                : 'ready'
            }
            size="lg"
          />
          <div>
            <div className="flex items-center gap-2 text-xs text-indigo-400 font-mono">
              <Sparkles className="w-3.5 h-3.5" />
              <span>Vera · Fact-Grounded AI + Deterministic DSCT Investigation Lab</span>
            </div>
            <h2 className="text-xl font-semibold tracking-tight text-white mt-1">
              Evidence-Grounded AI Triage &amp; Mathematical Proof Explainer
            </h2>
            <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
              Every AI brief, anomaly hypothesis, and plain-language DSCT walkthrough is strictly grounded in{' '}
              <span className="text-slate-200 font-medium">{activeCase.title}</span>{' '}
              (<span className="font-mono tabular-nums text-slate-300">{entities.length}</span> entities,{' '}
              <span className="font-mono tabular-nums text-slate-300">{relations.length}</span> direct edges,{' '}
              <span className="font-mono tabular-nums text-violet-300">{indirectPaths.length}</span> transitive R⁺ paths),
              separating observed evidence from investigative hypotheses with full SQLite audit logging.
            </p>
          </div>
        </div>

        {/* Custody & Role Status Stamp */}
        <div className="flex flex-col items-end gap-1.5 shrink-0">
          <div className="flex items-center gap-2 text-xs bg-[#0D131F] border border-[#1C2636] rounded-lg px-3 py-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-slate-300">{currentUser.name.split(' ')[0]}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono capitalize text-sky-400">{currentUser.role}</span>
            {currentUser.role === 'viewer' && (
              <span className="flex items-center gap-1 text-[10px] font-mono text-amber-400 ml-1">
                <Lock className="w-3 h-3" /> Read-only
              </span>
            )}
          </div>
          {lastAudit && (
            <button
              onClick={onOpenAudit}
              className="flex items-center gap-1.5 text-[11px] font-mono tabular-nums text-slate-400 hover:text-indigo-300 transition-colors"
              title="Open Chain-of-Custody Audit Log"
            >
              <History className="w-3 h-3 text-indigo-400" />
              <span>
                Audited {lastAudit.action} · {new Date(lastAudit.recordedAt).toLocaleTimeString()}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* Sub-navigation Rail */}
      <div className="inline-flex items-center gap-1 bg-[#0D131F] p-1 rounded-lg border border-[#1C2636] self-start flex-wrap">
        <button
          onClick={() => setSubTab('investigate')}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors ${
            subTab === 'investigate'
              ? 'bg-[#1A2438] text-white border-[#2E3F5C]'
              : 'text-slate-400 hover:text-slate-200 border-transparent'
          }`}
        >
          <Sparkles className="w-3.5 h-3.5 text-indigo-400" />
          <span>Fact-Grounded Case Assistant</span>
        </button>
        <button
          onClick={() => setSubTab('hybrid')}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors ${
            subTab === 'hybrid'
              ? 'bg-[#1A2438] text-white border-[#2E3F5C]'
              : 'text-slate-400 hover:text-slate-200 border-transparent'
          }`}
        >
          <Cpu className="w-3.5 h-3.5 text-emerald-400" />
          <span>Hybrid AI + Deterministic DSCT</span>
        </button>
        <button
          onClick={() => setSubTab('explain')}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors ${
            subTab === 'explain'
              ? 'bg-[#1A2438] text-white border-[#2E3F5C]'
              : 'text-slate-400 hover:text-slate-200 border-transparent'
          }`}
        >
          <BookOpen className="w-3.5 h-3.5 text-purple-400" />
          <span>DSCT Math & Path Explainer</span>
        </button>
      </div>

      {/* ================================================================= */}
      {/* SUBTAB 1: FACT-GROUNDED INVESTIGATION ASSISTANT                    */}
      {/* ================================================================= */}
      {subTab === 'investigate' && (
        <div className="space-y-5">
          {/* Action & Prompt Bar */}
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => runInvestigation('case_summary')}
                  disabled={investigateLoading}
                  className="h-9 px-3.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Generate Grounded Case Brief</span>
                </button>
                <button
                  onClick={() => runInvestigation('anomaly_hypotheses')}
                  disabled={investigateLoading}
                  className="h-9 px-3.5 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#29364D] disabled:opacity-50 text-slate-200 text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                  <span>Anomaly & Risk Hypotheses</span>
                </button>
              </div>

              {/* Path selector for Path Explanation */}
              <div className="flex items-center gap-2 flex-wrap">
                {customPathFocus ? (
                  <div className="flex items-center gap-2 h-9 px-3 rounded-lg bg-[#080C14] border border-indigo-700/60 text-xs font-mono text-indigo-300">
                    <Route className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      {customPathFocus.source} → {customPathFocus.target} ({customPathFocus.hops}h)
                    </span>
                    <button
                      onClick={() => setCustomPathFocus(null)}
                      className="text-slate-400 hover:text-white ml-1"
                      title="Clear custom path"
                    >
                      ✕
                    </button>
                  </div>
                ) : (
                  <select
                    value={selectedPathIndex}
                    onChange={(e) => setSelectedPathIndex(Number(e.target.value))}
                    disabled={indirectPaths.length === 0}
                    className="h-9 bg-[#080C14] border border-[#1C2636] rounded-lg px-2.5 text-xs font-mono text-slate-200 max-w-[260px] focus:outline-none focus:border-indigo-500/70"
                  >
                    {indirectPaths.length === 0 ? (
                      <option value={0}>No multi-hop R⁺ paths available</option>
                    ) : (
                      indirectPaths.map((p, idx) => (
                        <option key={`${p.source}-${p.target}-${idx}`} value={idx}>
                          {p.source} → {p.target} (+{p.hops} hops)
                        </option>
                      ))
                    )}
                  </select>
                )}
                <button
                  onClick={() => runInvestigation('path_explanation')}
                  disabled={investigateLoading || (!customPathFocus && indirectPaths.length === 0)}
                  className="h-9 px-3 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#29364D] disabled:opacity-40 text-slate-200 text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  <Route className="w-3.5 h-3.5 text-purple-400" />
                  <span>Explain Path</span>
                </button>
              </div>
            </div>

            {/* Free-form Case Question Input */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!question.trim()) return;
                void runInvestigation('custom_question');
              }}
              className="flex gap-2"
            >
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask a case-grounded question (e.g., Which entities connect to the exfiltration event and at what timestamps?)"
                className="flex-1 h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={investigateLoading || !question.trim()}
                className="h-9 px-4 rounded-lg bg-[#1A2438] hover:bg-[#24324C] border border-[#2E3F5C] disabled:opacity-40 text-white text-xs font-medium flex items-center gap-1.5 transition-colors shrink-0"
              >
                <Send className="w-3.5 h-3.5" />
                <span>Ask Case AI</span>
              </button>
            </form>
          </div>

          {investigateError && renderErrorBanner(investigateError, () => runInvestigation(lastInvestigateMode))}

          {investigateLoading && (
            <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-8 text-center space-y-2">
              <RefreshCw className="w-5 h-5 text-indigo-400 animate-spin mx-auto" />
              <div className="text-xs text-slate-300 font-medium">
                Grounding response against {entities.length} entities, {relations.length} relations, {indirectPaths.length} R⁺ paths, IOCs, and audit logs…
              </div>
            </div>
          )}

          {!investigateLoading && investigateResult && (
            <div className="space-y-5">
              {/* Executive Grounded Summary */}
              <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white">Grounded Executive Summary</h3>
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {investigateResult.model} · {new Date(investigateResult.generatedAt).toLocaleString()}
                  </span>
                </div>
                {investigateResult.model === 'deterministic-dsct-fallback' && (
                  <div className="px-3 py-2 rounded-lg bg-amber-950/35 border border-amber-700/50 flex flex-wrap items-center justify-between gap-2 text-[11px] text-amber-200">
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      Deterministic Proof Mode active while AI service is rate-limited (HTTP 429).
                    </span>
                    <button
                      type="button"
                      onClick={() => runInvestigation(lastInvestigateMode)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-100 font-medium"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Retry AI</span>
                    </button>
                  </div>
                )}
                <p className="text-xs text-slate-200 leading-relaxed">{investigateResult.executiveSummary}</p>

                {investigateResult.citedIds.length > 0 && (
                  <div className="pt-2 border-t border-[#1C2636] flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-mono text-slate-400 mr-1">Cited IDs:</span>
                    {investigateResult.citedIds.map((id) => renderIdChip(id, 'sum'))}
                  </div>
                )}
              </div>

              {/* Strictly Separated: Observed Evidence vs Investigative Hypotheses */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                {/* OBSERVED EVIDENCE */}
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <h3 className="text-sm font-semibold text-white">Observed Evidence</h3>
                    </div>
                    <span className="text-[11px] font-mono tabular-nums text-emerald-400">
                      {investigateResult.observedEvidence.length} Verified Facts
                    </span>
                  </div>

                  <div className="space-y-3">
                    {investigateResult.observedEvidence.map((obs, idx) => (
                      <div key={idx} className="p-3.5 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-2">
                        <p className="text-xs text-slate-200 leading-relaxed">{obs.fact}</p>
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <div className="flex flex-wrap items-center gap-1">
                            {(obs.citedIds || []).map((id) => renderIdChip(id, `obs-${idx}`))}
                          </div>
                          <div className="flex items-center gap-2 text-[10px] font-mono tabular-nums text-slate-400">
                            {obs.sourceModule && <span className="text-emerald-400/90">{obs.sourceModule}</span>}
                            {obs.timestamp && <span>{obs.timestamp}</span>}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* INVESTIGATIVE HYPOTHESES */}
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                      <h3 className="text-sm font-semibold text-white">Investigative Hypotheses</h3>
                    </div>
                    <span className="text-[11px] font-mono tabular-nums text-amber-400">
                      {investigateResult.investigativeHypotheses.length} Non-Proven Leads
                    </span>
                  </div>

                  <div className="space-y-3">
                    {investigateResult.investigativeHypotheses.map((hyp, idx) => (
                      <div key={idx} className="p-3.5 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-2.5">
                        <div className="flex items-start justify-between gap-2">
                          <p className="text-xs text-slate-200 leading-relaxed">{hyp.hypothesis}</p>
                          <span
                            className={`text-[10px] font-mono px-2 py-0.5 rounded border shrink-0 ${
                              hyp.confidence === 'High'
                                ? 'bg-amber-950/50 border-amber-700/60 text-amber-300'
                                : hyp.confidence === 'Medium'
                                ? 'bg-sky-950/50 border-sky-800/60 text-sky-300'
                                : 'bg-[#121A29] border-[#29364D] text-slate-400'
                            }`}
                          >
                            {hyp.confidence}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 bg-[#0D131F] border border-[#1C2636] rounded-lg p-2.5">
                          <span className="font-mono text-indigo-300">Verify via: </span>
                          {hyp.recommendedVerification}
                        </div>
                        {hyp.supportingIds && hyp.supportingIds.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="text-[10px] font-mono text-slate-500 mr-1">Basis:</span>
                            {hyp.supportingIds.map((id) => renderIdChip(id, `hyp-${idx}`))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Evidence Gaps */}
              {investigateResult.evidenceGaps.length > 0 && (
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-2">
                  <span className="text-xs font-semibold text-slate-300">Evidence Gaps & Custody Considerations</span>
                  <ul className="list-disc list-inside space-y-1 text-xs text-slate-400">
                    {investigateResult.evidenceGaps.map((gap, i) => (
                      <li key={i}>{gap}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {!investigateLoading && !investigateResult && !investigateError && (
            <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-8 text-center space-y-2">
              <Sparkles className="w-6 h-6 text-indigo-400 mx-auto opacity-80" />
              <h3 className="text-sm font-semibold text-white">Ready for Fact-Grounded Analysis</h3>
              <p className="text-xs text-slate-400 max-w-lg mx-auto leading-relaxed">
                Click <strong className="text-slate-200">Generate Grounded Case Brief</strong>, test{' '}
                <strong className="text-slate-200">Anomaly Hypotheses</strong>, or ask a question above. All findings cite
                exact entity/event IDs and timestamps from the active case and are recorded to the SQLite audit log.
              </p>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* SUBTAB 2: HYBRID AI + DETERMINISTIC DSCT ANALYZER                 */}
      {/* ================================================================= */}
      {subTab === 'hybrid' && (
        <div className="space-y-5">
          {/* Inputs Panel */}
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Deterministic DSCT Inputs + AI Triage</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  The Python DSCT engine runs Regex IOC extraction, DFA tape simulation, CFG parsing, and PDA stack validation first so all formal verdicts remain 100% deterministic and reproducible.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    setHybridLogs(logsText);
                    setHybridDfa(dfaSequence);
                    setHybridCfg(cfgLine);
                    setHybridPda(pdaInput);
                  }}
                  className="h-9 px-3 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] text-xs text-slate-300 transition-colors"
                >
                  Load Active Case Inputs
                </button>
                <button
                  onClick={() => runHybridAnalysis()}
                  disabled={hybridLoading}
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{hybridLoading ? 'Running DSCT + AI…' : 'Run Hybrid DSCT + AI Triage'}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
              <div className="space-y-1.5">
                <label className="block font-mono text-slate-400">Raw Log Corpus (Unit 4 · Regex IOC Extractor)</label>
                <textarea
                  value={hybridLogs}
                  onChange={(e) => setHybridLogs(e.target.value)}
                  rows={5}
                  className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg p-3 font-mono tabular-nums text-xs text-cyan-300 focus:outline-none resize-none"
                />
              </div>

              <div className="space-y-3">
                <div>
                  <label className="block font-mono text-slate-400 mb-1">
                    Unit 3 · DFA Attack Sequence (Σ = {'{'}s, a, l, e, x{'}'})
                  </label>
                  <input
                    type="text"
                    value={hybridDfa}
                    onChange={(e) => setHybridDfa(e.target.value)}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 font-mono text-xs text-slate-200 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block font-mono text-slate-400 mb-1">Unit 5 · CFG Structured Log Line</label>
                  <input
                    type="text"
                    value={hybridCfg}
                    onChange={(e) => setHybridCfg(e.target.value)}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 font-mono text-xs text-slate-200 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block font-mono text-slate-400 mb-1">Unit 6 · PDA Nested Evidence Delimiters</label>
                  <input
                    type="text"
                    value={hybridPda}
                    onChange={(e) => setHybridPda(e.target.value)}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 font-mono text-xs text-slate-200 focus:outline-none"
                  />
                </div>
              </div>
            </div>
          </div>

          {hybridFatalError && (
            <div className="p-4 rounded-xl bg-[#1A1016] border border-rose-700/60 text-rose-200 text-xs flex items-center gap-2">
              <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{hybridFatalError}</span>
            </div>
          )}

          {/* Deterministic Python Verdicts Strip (ALWAYS shown — reproducible independent of AI) */}
          {activeDeterministic && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-mono text-emerald-400">
                  Deterministic Python DSCT Engine Verdicts (Reproducible)
                </span>
                <button
                  onClick={() =>
                    onSyncDsctInputs({
                      logs: hybridLogs,
                      dfaSeq: hybridDfa,
                      cfg: hybridCfg,
                      pda: hybridPda,
                    })
                  }
                  className="text-xs text-indigo-400 hover:text-indigo-300 font-medium transition-colors"
                >
                  Sync Inputs to Units 3–6 Tabs →
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                {/* Regex IOC Card */}
                <div className="p-4 rounded-xl bg-[#0D131F] border border-[#1C2636] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-300">
                      <FileSearch className="w-3.5 h-3.5 text-amber-400" />
                      Unit 4 · Regex IOCs
                    </span>
                    <span className="font-mono tabular-nums text-amber-300 font-semibold">
                      {flattenedIocs.length} found
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">
                    {Object.entries(activeDeterministic.regex_analysis || {})
                      .filter(([, v]) => v.count > 0)
                      .map(([k, v]) => `${k}:${v.count}`)
                      .join(' · ') || 'No IOCs matched'}
                  </div>
                </div>

                {/* DFA Verdict Card */}
                <div className="p-4 rounded-xl bg-[#0D131F] border border-[#1C2636] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-300">
                      <Cpu className="w-3.5 h-3.5 text-rose-400" />
                      Unit 3 · DFA Tape
                    </span>
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        activeDeterministic.dfa_analysis?.is_accepted ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {activeDeterministic.dfa_analysis?.is_accepted ? 'ACCEPT (ALERT)' : 'SUB-THRESHOLD'}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400 truncate">
                    State: {activeDeterministic.dfa_analysis?.final_state}
                  </div>
                </div>

                {/* CFG Verdict Card */}
                <div className="p-4 rounded-xl bg-[#0D131F] border border-[#1C2636] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-300">
                      <FolderTree className="w-3.5 h-3.5 text-emerald-400" />
                      Unit 5 · CFG Tree
                    </span>
                    <span className="font-mono text-[11px] text-emerald-400 font-semibold">PARSED</span>
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400 truncate">
                    Root: {activeDeterministic.cfg_analysis?.parse_tree?.name} (
                    {activeDeterministic.cfg_analysis?.parse_tree?.children?.length || 0} branches)
                  </div>
                </div>

                {/* PDA Verdict Card */}
                <div className="p-4 rounded-xl bg-[#0D131F] border border-[#1C2636] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-1.5 font-medium text-slate-300">
                      <Terminal className="w-3.5 h-3.5 text-sky-400" />
                      Unit 6 · PDA Stack
                    </span>
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        activeDeterministic.pda_analysis?.is_accepted ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {activeDeterministic.pda_analysis?.is_accepted ? 'VALID' : 'REJECTED'}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400 truncate">
                    Stack: [{(activeDeterministic.pda_analysis?.final_stack || ['Z0']).join(', ')}]
                  </div>
                </div>
              </div>

              {/* Deterministic IOC Commit Bar (RBAC-Protected Server Mutation) */}
              {flattenedIocs.length > 0 && (
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-200">
                      Deterministic Regex IOCs (Click to Commit into Case Evidence)
                    </span>
                    <span className="text-[11px] font-mono text-slate-400">
                      RBAC: {currentUser.role === 'viewer' ? 'Blocked for Viewer (HTTP 403 + Audit)' : 'Write Enabled'}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {flattenedIocs.slice(0, 12).map((item, idx) => {
                      const key = `${item.category}:${item.value}`;
                      const alreadyCommitted = committedIocKeys.has(key);
                      const isBusy = committingKey === key;
                      return (
                        <button
                          key={`${key}-${idx}`}
                          onClick={() => handleCommitIoc(item.value, item.category)}
                          disabled={alreadyCommitted || isBusy}
                          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono tabular-nums transition-colors ${
                            alreadyCommitted
                              ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300'
                              : 'bg-[#080C14] hover:bg-[#121A29] border-[#1C2636] hover:border-indigo-500/60 text-slate-200'
                          }`}
                        >
                          <span className="text-[10px] text-slate-500 uppercase">{item.category}</span>
                          <span>{item.value}</span>
                          {alreadyCommitted ? (
                            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <PlusCircle className="w-3 h-3 text-indigo-400" />
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Non-blocking AI Error Banner (even when deterministic DSCT succeeded!) */}
          {hybridAiError && renderErrorBanner(hybridAiError, () => runHybridAnalysis())}

          {/* AI Hybrid Synthesis Output */}
          {hybridAi && (
            <div className="space-y-5">
              <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white">AI Hybrid DSCT Synthesis</h3>
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {hybridAi.model} · {new Date(hybridAi.generatedAt).toLocaleString()}
                  </span>
                </div>
                {hybridAi.model === 'deterministic-dsct-fallback' && (
                  <div className="px-3 py-2 rounded-lg bg-amber-950/35 border border-amber-700/50 flex flex-wrap items-center justify-between gap-2 text-[11px] text-amber-200">
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      Deterministic Hybrid Synthesis active while AI service is rate-limited (HTTP 429).
                    </span>
                    <button
                      type="button"
                      onClick={() => runHybridAnalysis()}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-100 font-medium"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Retry AI</span>
                    </button>
                  </div>
                )}
                <p className="text-xs text-slate-200 leading-relaxed">{hybridAi.summary}</p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                {/* Observed Engine Verdicts */}
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-3">
                  <div className="flex items-center gap-2 pb-2.5 border-b border-[#1C2636]">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <h4 className="text-sm font-semibold text-white">Observed Deterministic Verdicts</h4>
                  </div>
                  <div className="space-y-2.5">
                    {hybridAi.observedEngineVerdicts.map((v, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#080C14] border border-[#1C2636] space-y-1.5">
                        <p className="text-xs text-slate-200 leading-relaxed">{v.fact}</p>
                        <div className="flex flex-wrap items-center gap-1">
                          {(v.citedIds || []).map((id) => renderIdChip(id, `hv-${idx}`))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Triage Hypotheses */}
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-3">
                  <div className="flex items-center gap-2 pb-2.5 border-b border-[#1C2636]">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    <h4 className="text-sm font-semibold text-white">Investigative Triage Hypotheses</h4>
                  </div>
                  <div className="space-y-2.5">
                    {hybridAi.triageHypotheses.map((h, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#080C14] border border-[#1C2636] space-y-2">
                        <div className="flex items-start justify-between gap-2">
                          <p className="text-xs text-slate-200 leading-relaxed">{h.hypothesis}</p>
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#0D131F] border border-[#1C2636] text-amber-300 shrink-0">
                            {h.confidence}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          <span className="font-mono text-indigo-300">Verify: </span>
                          {h.recommendedVerification}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Suggested Deterministic Follow-Up Checks */}
              {hybridAi.suggestedNextChecks.length > 0 && (
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-3">
                  <h4 className="text-sm font-semibold text-white">Recommended Deterministic Follow-Up Checks</h4>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {hybridAi.suggestedNextChecks.map((chk, idx) => (
                      <div
                        key={idx}
                        className="p-3.5 rounded-xl bg-[#080C14] border border-[#1C2636] flex items-start justify-between gap-3"
                      >
                        <div className="space-y-1 min-w-0">
                          <span className="text-[10px] font-mono uppercase text-indigo-400">{chk.module}</span>
                          <div className="text-xs font-mono text-cyan-300 break-all">{chk.input}</div>
                          <p className="text-[11px] text-slate-400">{chk.rationale}</p>
                        </div>
                        {['dfa', 'cfg', 'pda'].includes(chk.module) && (
                          <button
                            onClick={() => {
                              if (chk.module === 'dfa') {
                                setHybridDfa(chk.input);
                                void runHybridAnalysis({ dfa: chk.input });
                              } else if (chk.module === 'cfg') {
                                setHybridCfg(chk.input);
                                void runHybridAnalysis({ cfg: chk.input });
                              } else if (chk.module === 'pda') {
                                setHybridPda(chk.input);
                                void runHybridAnalysis({ pda: chk.input });
                              }
                            }}
                            className="h-8 px-2.5 rounded-md bg-[#121A29] hover:bg-[#1A2438] border border-[#29364D] text-[11px] text-slate-200 shrink-0"
                          >
                            Run
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* SUBTAB 3: PLAIN-LANGUAGE DSCT MATH & PATH EXPLAINER               */}
      {/* ================================================================= */}
      {subTab === 'explain' && (
        <div className="space-y-5">
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block font-mono text-slate-400 mb-1.5">DSCT Proof / Artifact to Explain</label>
                <select
                  value={explainTopic}
                  onChange={(e) => setExplainTopic(e.target.value as ExplainTopic)}
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-2.5 text-slate-200 focus:outline-none"
                >
                  <option value="warshall_step">Warshall Pivot Step (W₀…Wₙ)</option>
                  <option value="relation_properties">Equivalence / Poset Property Check</option>
                  <option value="selected_path">Selected Source → Target Path</option>
                  <option value="quotient_partition">Quotient Set Partition (V / R)</option>
                  <option value="function_bijectivity">Function Bijectivity (owner: File → Person)</option>
                  <option value="nfa_to_dfa">NFA → DFA Subset Construction</option>
                </select>
              </div>

              {explainTopic === 'warshall_step' && (
                <div>
                  <label className="block font-mono text-slate-400 mb-1.5">Select Pivot Matrix W_k</label>
                  <select
                    value={warshallStepIdx}
                    onChange={(e) => setWarshallStepIdx(Number(e.target.value))}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-2.5 font-mono text-slate-200 focus:outline-none"
                  >
                    {warshallSteps.map((st, idx) => (
                      <option key={idx} value={idx}>
                        W_{st.k}: {st.pivot_node ? `Pivot ${st.pivot_node}` : 'Initial Matrix'} (
                        {st.new_inferences?.length || 0} new links)
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {explainTopic === 'relation_properties' && (
                <div>
                  <label className="block font-mono text-slate-400 mb-1.5">Select Relation Model</label>
                  <select
                    value={relationMode}
                    onChange={(e) => setRelationMode(e.target.value as any)}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-2.5 text-slate-200 focus:outline-none"
                  >
                    <option value="case">Current Case Direct Relation R</option>
                    <option value="alias">Demo: "alias" (Equivalence Relation)</option>
                    <option value="happened_before">Demo: "happened_before" (Partial Order)</option>
                  </select>
                </div>
              )}

              {explainTopic === 'selected_path' && (
                <div>
                  <label className="block font-mono text-slate-400 mb-1.5">Select Transitive Path</label>
                  <select
                    value={selectedPathIndex}
                    onChange={(e) => {
                      setCustomPathFocus(null);
                      setSelectedPathIndex(Number(e.target.value));
                    }}
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-2.5 font-mono text-slate-200 focus:outline-none"
                  >
                    {indirectPaths.length === 0 ? (
                      <option value={0}>No multi-hop paths in current case</option>
                    ) : (
                      indirectPaths.map((p, idx) => (
                        <option key={idx} value={idx}>
                          {p.source} → {p.target} (+{p.hops} hops)
                        </option>
                      ))
                    )}
                  </select>
                </div>
              )}

              <div className="flex items-end">
                <button
                  onClick={() => runExplainer()}
                  disabled={explainLoading}
                  className="w-full h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium flex items-center justify-center gap-1.5 transition-colors"
                >
                  <BookOpen className="w-3.5 h-3.5" />
                  <span>{explainLoading ? 'Explaining Proof…' : 'Explain in Plain Language'}</span>
                </button>
              </div>
            </div>

            <input
              type="text"
              value={explainQuestion}
              onChange={(e) => setExplainQuestion(e.target.value)}
              placeholder="Optional focus question (e.g., Why did symmetry fail here, or why does this pivot unlock new indirect links?)"
              className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
            />
          </div>

          {explainError && renderErrorBanner(explainError, () => runExplainer())}

          {explainLoading && (
            <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-8 text-center space-y-2">
              <RefreshCw className="w-5 h-5 text-purple-400 animate-spin mx-auto" />
              <div className="text-xs text-slate-300">Translating deterministic DSCT proof into forensic language…</div>
            </div>
          )}

          {!explainLoading && explainResult && (
            <div className="space-y-5">
              <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-white">Plain-Language Explanation</h3>
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {explainResult.topic} · {explainResult.model}
                  </span>
                </div>
                {explainResult.model === 'deterministic-dsct-fallback' && (
                  <div className="px-3 py-2 rounded-lg bg-amber-950/35 border border-amber-700/50 flex flex-wrap items-center justify-between gap-2 text-[11px] text-amber-200">
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      Deterministic DSCT Explanation active while AI service is rate-limited (HTTP 429).
                    </span>
                    <button
                      type="button"
                      onClick={() => runExplainer()}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-100 font-medium"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Retry AI</span>
                    </button>
                  </div>
                )}
                <p className="text-xs text-slate-200 leading-relaxed">{explainResult.plainLanguageSummary}</p>
                <div className="p-3.5 rounded-lg bg-[#080C14] border border-[#1C2636] text-xs text-slate-300 leading-relaxed">
                  <span className="font-mono text-indigo-300 font-medium">Forensic Significance: </span>
                  {explainResult.forensicSignificance}
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-3">
                  <div className="flex items-center gap-2 pb-2.5 border-b border-[#1C2636]">
                    <Layers className="w-4 h-4 text-emerald-400" />
                    <h4 className="text-sm font-semibold text-white">Observed Mathematical Facts</h4>
                  </div>
                  <div className="space-y-2.5">
                    {explainResult.observedMathematicalFacts.map((f, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#080C14] border border-[#1C2636] space-y-1.5">
                        <p className="text-xs text-slate-200 leading-relaxed">{f.fact}</p>
                        <div className="flex flex-wrap items-center gap-1">
                          {(f.citedIds || []).map((id) => renderIdChip(id, `ef-${idx}`))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 space-y-3">
                  <div className="flex items-center gap-2 pb-2.5 border-b border-[#1C2636]">
                    <ArrowRight className="w-4 h-4 text-amber-400" />
                    <h4 className="text-sm font-semibold text-white">Investigative Hypotheses</h4>
                  </div>
                  <div className="space-y-2.5">
                    {explainResult.investigativeHypotheses.map((h, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#080C14] border border-[#1C2636] space-y-1.5">
                        <p className="text-xs text-slate-200 leading-relaxed">{h.hypothesis}</p>
                        <div className="text-[11px] text-slate-400">
                          <span className="font-mono text-indigo-300">Verify: </span>
                          {h.recommendedVerification}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
