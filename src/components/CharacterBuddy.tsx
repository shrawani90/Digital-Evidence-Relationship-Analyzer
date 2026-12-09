import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  ActiveGraphPathContext,
  AiErrorPayload,
  AuditLogEntry,
  BuddyResponseResult,
  BuddyVisualState,
  BuddyWorkspaceContext,
  CaseStudy,
  DSCTAnalysisResponse,
  EvidenceEntity,
  EvidenceRelation,
  RelationsLiveContext,
  SqlDbLiveContext,
  User,
} from '../types';
import { ActiveTab } from './Header';
import {
  AiAuditStamp,
  buildCaseEvidenceContext,
  requestCharacterBuddy,
} from '../services/aiClient';
import { CharacterBuddyAvatar } from './CharacterBuddyAvatar';
import {
  AlertTriangle,
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Eye,
  History,
  Lock,
  Minus,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  CheckCircle2,
  Lightbulb,
} from 'lucide-react';

interface CharacterBuddyProps {
  activeCase: CaseStudy;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  dsctData: DSCTAnalysisResponse | null;
  currentUser: User;
  activeTab: ActiveTab;
  selectedEntityId: string | null;
  activePath: ActiveGraphPathContext | null;
  relationsContext: RelationsLiveContext;
  sqlContext: SqlDbLiveContext;
  activeModal: string | null;
  dfaSequence: string;
  cfgLine: string;
  pdaInput: string;
  rbacNotice: string | null;
  onJumpToEntity: (entityId: string) => void;
  onOpenFullAiLab: () => void;
  onOpenAudit: () => void;
}

const TAB_LABELS: Record<ActiveTab, string> = {
  graph: 'Evidence Graph',
  database: 'Evidence Database',
  sql_db: 'SQLite & n-ary Relations',
  ai_assistant: 'AI Assistant Lab',
  sets: 'Unit 1 · Set Theory',
  relations: 'Unit 2 · Relations & Warshall',
  automata: 'Unit 3 · Automata & DFA',
  regex: 'Unit 4 · Regex IOCs',
  cfg: 'Unit 5 · CFG & Parse Trees',
  pda: 'Unit 6 · PDA Stack',
};

const STATE_LABELS: Record<BuddyVisualState, { label: string; color: string }> = {
  ready: { label: 'Ready', color: 'text-indigo-300' },
  analyzing: { label: 'Analyzing...', color: 'text-sky-300' },
  path_highlighted: { label: 'Path Highlighted', color: 'text-violet-300' },
  proof_verified: { label: 'Proof Verified', color: 'text-emerald-300' },
  viewer_restricted: { label: 'Viewer Read-Only', color: 'text-amber-300' },
  fallback: { label: 'Deterministic Fallback', color: 'text-rose-300' },
};

export const CharacterBuddy: React.FC<CharacterBuddyProps> = ({
  activeCase,
  entities,
  relations,
  dsctData,
  currentUser,
  activeTab,
  selectedEntityId,
  activePath,
  relationsContext,
  sqlContext,
  activeModal,
  dfaSequence,
  cfgLine,
  pdaInput,
  rbacNotice,
  onJumpToEntity,
  onOpenFullAiLab,
  onOpenAudit,
}) => {
  const [isOpen, setIsOpen] = useState<boolean>(false);
  const [isMinimized, setIsMinimized] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [questionInput, setQuestionInput] = useState<string>('');
  const [response, setResponse] = useState<BuddyResponseResult | null>(null);
  const [error, setError] = useState<AiErrorPayload | null>(null);
  const [lastAudit, setLastAudit] = useState<AiAuditStamp | null>(null);
  const [lastRequestArgs, setLastRequestArgs] = useState<{
    question?: string;
    intent: 'explain_screen' | 'ask_question' | 'explain_rbac_audit';
  } | null>(null);
  const [history, setHistory] = useState<Array<{ role: 'user' | 'buddy'; text: string }>>([]);
  const [recentAuditLogs, setRecentAuditLogs] = useState<AuditLogEntry[]>([]);

  const contentScrollRef = useRef<HTMLDivElement>(null);

  const entityIdSet = useMemo(() => new Set(entities.map((e) => e.id)), [entities]);
  const selectedEntity = useMemo(
    () => entities.find((e) => e.id === selectedEntityId) || null,
    [entities, selectedEntityId]
  );

  // Fetch recent audit logs when companion opens or active case changes
  useEffect(() => {
    if (!isOpen) return;
    let cancelled = false;
    fetch(`/api/audit-logs?case_id=${encodeURIComponent(activeCase.id)}`)
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => {
        if (!cancelled && Array.isArray(data)) {
          setRecentAuditLogs(data.slice(0, 12));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [isOpen, activeCase.id, lastAudit]);

  // Clear stale response notice when switching cases
  useEffect(() => {
    setResponse(null);
    setError(null);
    setHistory([]);
  }, [activeCase.id]);

  // Compute live deterministic DSCT summary for grounding
  const dsctSummary = useMemo(() => {
    if (!dsctData) return undefined;
    const steps = dsctData.relations_and_closure?.steps || [];
    const currentWarshall = steps[relationsContext.stepIdx] || steps[0];
    const totalIocs = Object.values(dsctData.regex_analysis || {}).reduce(
      (sum, item) => sum + (item?.count || 0),
      0
    );
    return {
      universeSize: dsctData.set_theory?.universe_size,
      isPartitionValid: dsctData.set_theory?.is_partition_valid,
      pie3Sets: dsctData.set_theory?.pie_3_sets,
      directEdges: dsctData.relations_and_closure?.direct_count,
      totalClosurePairs: dsctData.relations_and_closure?.total_closure_pairs,
      indirectConnectionsCount: dsctData.relations_and_closure?.indirect_connections?.length || 0,
      currentWarshallStep: currentWarshall
        ? {
            k: currentWarshall.k,
            pivot_node: currentWarshall.pivot_node,
            description: currentWarshall.description,
            new_count: currentWarshall.new_count ?? currentWarshall.new_inferences?.length ?? 0,
            new_inferences: (currentWarshall.new_inferences || []).slice(0, 6),
          }
        : null,
      relationProperties: dsctData.relations_and_closure?.properties,
      quotientSetCount: dsctData.relations_and_closure?.quotient_set?.length || 0,
      compositionTotalPairs: dsctData.relation_composition?.total_composed_pairs,
      functionAnalysis: dsctData.function_analysis
        ? {
            is_function: dsctData.function_analysis.is_function,
            injective: dsctData.function_analysis.injective,
            surjective: dsctData.function_analysis.surjective,
            bijective: dsctData.function_analysis.bijective,
          }
        : null,
      nfaStatesCount: dsctData.nfa_to_dfa?.nfa?.states?.length,
      dfaStatesCount: dsctData.nfa_to_dfa?.dfa?.states?.length,
      dfaVerdict: {
        input: dfaSequence,
        finalState: dsctData.dfa_analysis?.final_state,
        isAccepted: dsctData.dfa_analysis?.is_accepted,
      },
      regexTotalIocs: totalIocs,
      cfgParsedLine: dsctData.cfg_analysis?.parsed_line,
      pdaVerdict: {
        input: pdaInput,
        isAccepted: dsctData.pda_analysis?.is_accepted,
        errorMessage: dsctData.pda_analysis?.error_message,
        finalStack: dsctData.pda_analysis?.final_stack,
      },
    };
  }, [dsctData, relationsContext.stepIdx, dfaSequence, pdaInput]);

  // Determine Vera's subtle visual state from live context
  const visualState: BuddyVisualState = useMemo(() => {
    if (loading) return 'analyzing';
    if (error) return 'fallback';
    if (rbacNotice || currentUser.role === 'viewer') return 'viewer_restricted';
    if (activeTab === 'graph' && activePath) return 'path_highlighted';
    if (
      (activeTab === 'sql_db' && sqlContext.comparison?.mathematical_equivalence) ||
      (activeTab === 'automata' && dsctData?.dfa_analysis?.is_accepted) ||
      (activeTab === 'pda' && dsctData?.pda_analysis?.is_accepted) ||
      (activeTab === 'relations' && (dsctData?.relations_and_closure?.steps?.length || 0) > 0 && response?.buddyMood === 'proof_verified')
    ) {
      return 'proof_verified';
    }
    if (response?.buddyMood && response.activeTab === activeTab) {
      return response.buddyMood;
    }
    return 'ready';
  }, [
    loading,
    error,
    rbacNotice,
    currentUser.role,
    activeTab,
    activePath,
    sqlContext.comparison,
    dsctData,
    response,
  ]);

  // Context whisper shown in the collapsed dock
  const liveContextWhisper = useMemo(() => {
    if (loading) return `Inspecting ${TAB_LABELS[activeTab]}...`;
    if (error) return 'AI offline · Deterministic DSCT active';
    if (rbacNotice) return 'Read-only Viewer write blocked (403)';
    if (activeTab === 'graph' && activePath) {
      return `Path ${activePath.source} → ${activePath.target} (${activePath.hops} ${activePath.hops === 1 ? 'hop' : 'hops'})`;
    }
    if (activeTab === 'graph' && selectedEntity) {
      return `Selected: ${selectedEntity.id} (${selectedEntity.type})`;
    }
    if (activeTab === 'relations') {
      if (relationsContext.subTab === 'warshall') {
        const step = dsctData?.relations_and_closure?.steps?.[relationsContext.stepIdx];
        return `Warshall W${step?.k ?? relationsContext.stepIdx}${step?.pivot_node ? ` · pivot ${step.pivot_node}` : ''}`;
      }
      if (relationsContext.subTab === 'properties') {
        return `Property Prover · ${relationsContext.relationMode.replace('_', ' ')}`;
      }
      return `Unit 2 · ${relationsContext.subTab}`;
    }
    if (activeTab === 'sql_db') {
      return sqlContext.comparison?.mathematical_equivalence
        ? 'SQL WITH RECURSIVE ≡ Warshall verified'
        : 'SQLite n-ary relations & B-Tree';
    }
    if (activeTab === 'automata') {
      return dsctData?.dfa_analysis?.is_accepted
        ? `DFA accepted (${dsctData.dfa_analysis.final_state})`
        : `DFA state ${dsctData?.dfa_analysis?.final_state || 'q0'}`;
    }
    if (activeTab === 'pda') {
      return dsctData?.pda_analysis?.is_accepted ? 'PDA stack balanced' : 'PDA stack mismatch';
    }
    return `${TAB_LABELS[activeTab]} · ${entities.length} artifacts`;
  }, [
    loading,
    error,
    rbacNotice,
    activeTab,
    activePath,
    selectedEntity,
    relationsContext,
    dsctData,
    sqlContext,
    entities.length,
  ]);

  // Context-aware quick actions tailored to every feature & DSCT unit
  const quickPrompts = useMemo(() => {
    const prompts: Array<{ label: string; question: string; intent?: 'explain_screen' | 'ask_question' | 'explain_rbac_audit' }> = [];

    if (activeTab === 'graph') {
      if (activePath) {
        prompts.push({
          label: `Explain ${activePath.hops}-hop path`,
          question: `Walk me step-by-step through the highlighted shortest path from ${activePath.source} to ${activePath.target} (${activePath.nodeIds.join(' -> ')}), citing exact timestamps and separating observed hops from hypotheses.`,
        });
      }
      prompts.push({
        label: 'Explain graph & reachability',
        question: 'Explain what is happening on this Evidence Graph right now, including direct links and the highest-impact indirect Warshall multi-hop connections.',
      });
      if (selectedEntity) {
        prompts.push({
          label: `Inspect ${selectedEntity.id}`,
          question: `Explain the role of selected entity ${selectedEntity.id} (${selectedEntity.name}) in the active case using observed relations and transitive reachability.`,
        });
      }
    } else if (activeTab === 'database') {
      prompts.push(
        {
          label: 'Summarize evidence table',
          question: 'Summarize the seized entities and directed relations in the Evidence Database, citing IDs and noting any missing timestamps or coverage gaps.',
        },
        {
          label: 'Check RBAC edit rules',
          question: 'Explain what my current role can and cannot modify in the Evidence Database and how actions are logged.',
          intent: 'explain_rbac_audit',
        }
      );
    } else if (activeTab === 'sql_db') {
      prompts.push(
        {
          label: 'WITH RECURSIVE vs Warshall',
          question: 'Explain how SQLite WITH RECURSIVE compares against Python Roy-Warshall in this view and why both compute the same transitive closure.',
        },
        {
          label: 'n-ary schema & B-Tree',
          question: 'Explain how the edges table models a mathematical n-ary relation with CHECK/FOREIGN KEY/UNIQUE constraints, B-Tree index speedup, and Firestore cloud sync.',
        }
      );
    } else if (activeTab === 'sets') {
      prompts.push(
        {
          label: 'Explain 3-Set PIE',
          question: 'Explain the 3-set Principle of Inclusion-Exclusion calculation and why the universe U partitions cleanly across entity types in this case.',
        },
        {
          label: 'Check set cardinalities',
          question: 'Walk through the cardinalities of People, Devices, Files, Accounts, Events, and IPs in the active case.',
        }
      );
    } else if (activeTab === 'relations') {
      const step = dsctData?.relations_and_closure?.steps?.[relationsContext.stepIdx];
      prompts.push(
        {
          label: `Explain Warshall W${step?.k ?? relationsContext.stepIdx}`,
          question: `Explain Warshall step W${step?.k ?? relationsContext.stepIdx} (pivot: ${step?.pivot_node || 'initial matrix'}) in plain forensic English, citing any newly discovered indirect paths.`,
        },
        {
          label: 'Explain property proof',
          question: `Explain the reflexive, symmetric, antisymmetric, and transitive property checks for the "${relationsContext.relationMode}" relation mode, including equivalence relation vs partial order (poset).`,
        },
        {
          label: 'R∘S, quotient & functions',
          question: 'Explain Boolean relation composition R o S, the quotient set partition V/R, and whether owner(file)->person is injective, surjective, or bijective in this case.',
        }
      );
    } else if (activeTab === 'automata') {
      prompts.push(
        {
          label: 'Explain NFA → DFA',
          question: 'Explain how the Subset Construction table converts the attack-pattern NFA into the deterministic DFA shown here.',
        },
        {
          label: 'Explain DFA tape verdict',
          question: `Explain why the current DFA input sequence "${dfaSequence}" ended in state ${dsctData?.dfa_analysis?.final_state || 'q0'} (${dsctData?.dfa_analysis?.is_accepted ? 'ACCEPTED' : 'REJECTED'}).`,
        }
      );
    } else if (activeTab === 'regex') {
      prompts.push(
        {
          label: 'Explain Regex IOC hits',
          question: 'Explain the deterministic Regular Expression IOC matches extracted from the forensic logs and correlate them to existing case entities.',
        },
        {
          label: 'Spot unmapped IOCs',
          question: 'Which extracted IOCs from the logs are not yet linked to entities in the active case, and what should I check next?',
        }
      );
    } else if (activeTab === 'cfg') {
      prompts.push({
        label: 'Explain CFG parse tree',
        question: `Explain how the Context-Free Grammar production rules derive the parse tree for the current log line: "${cfgLine}".`,
      });
    } else if (activeTab === 'pda') {
      prompts.push({
        label: 'Explain PDA stack trace',
        question: `Explain the Pushdown Automaton LIFO stack verdict for "${pdaInput}" (${dsctData?.pda_analysis?.is_accepted ? 'VALID' : 'REJECTED'}) and why a regular DFA cannot perform nested bracket matching.`,
      });
    } else {
      prompts.push({
        label: 'What is going on in this case?',
        question: 'Give me a concise fact-grounded briefing of the active case, citing key entity IDs, multi-hop chains, and IOCs.',
      });
    }

    if (currentUser.role === 'viewer' || activeModal === 'report' || activeModal === 'audit') {
      prompts.push({
        label: 'RBAC, Audit & Report',
        question: 'Explain how RBAC permissions, SQLite audit logging, and the printable Case Report protect chain-of-custody in this workspace.',
        intent: 'explain_rbac_audit',
      });
    }

    return prompts.slice(0, 3);
  }, [
    activeTab,
    activePath,
    selectedEntity,
    relationsContext,
    dsctData,
    dfaSequence,
    cfgLine,
    pdaInput,
    currentUser.role,
    activeModal,
  ]);

  const buildWorkspacePayload = (): BuddyWorkspaceContext => ({
    activeTab,
    activeTabLabel: TAB_LABELS[activeTab],
    userRole: currentUser.role,
    userName: currentUser.name,
    selectedEntityId,
    activePath,
    relationsContext,
    sqlContext,
    activeModal,
    dfaSequence,
    cfgLine,
    pdaInput,
    dsctSummary,
  });

  const handleAskBuddy = async (opts?: {
    question?: string;
    intent?: 'explain_screen' | 'ask_question' | 'explain_rbac_audit';
  }) => {
    const cleanQuestion = opts?.question?.trim();
    const intent = opts?.intent || (cleanQuestion ? 'ask_question' : 'explain_screen');

    setIsMinimized(false);
    setIsOpen(true);
    setLoading(true);
    setError(null);
    setLastRequestArgs({ question: cleanQuestion, intent });

    const caseContext = buildCaseEvidenceContext({
      activeCase,
      entities,
      relations,
      dsctData,
      auditLogs: recentAuditLogs,
    });

    const apiResp = await requestCharacterBuddy({
      context: caseContext,
      workspaceContext: buildWorkspacePayload(),
      question: cleanQuestion,
      intent,
      history,
      currentUser,
    });

    setLoading(false);
    if (apiResp.audit) setLastAudit(apiResp.audit);

    if (apiResp.status === 'success' && apiResp.result) {
      setResponse(apiResp.result);
      setQuestionInput('');
      setHistory((prev) => [
        ...prev.slice(-4),
        { role: 'user', text: cleanQuestion || `Explain ${TAB_LABELS[activeTab]}` },
        { role: 'buddy', text: apiResp.result!.whatsGoingOn },
      ]);
      requestAnimationFrame(() => {
        contentScrollRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
      });
    } else {
      setError(
        apiResp.error || {
          code: 'MODEL_ERROR',
          message: 'Vera could not reach the AI service right now. Deterministic DSCT engines remain active.',
          retryable: true,
        }
      );
    }
  };

  // Deterministic local snapshot shown alongside error banner when Gemini is unavailable
  const deterministicFallbackItems = useMemo(() => {
    const items: string[] = [
      `Case ${activeCase.id}: ${entities.length} entities, ${relations.length} direct edges, ${dsctData?.relations_and_closure?.indirect_connections?.length || 0} indirect Warshall paths.`,
    ];
    if (activePath) {
      items.push(
        `Highlighted path: ${activePath.nodeIds.join(' → ')} (${activePath.hops} ${activePath.hops === 1 ? 'hop' : 'hops'}).`
      );
    }
    if (activeTab === 'relations') {
      const step = dsctData?.relations_and_closure?.steps?.[relationsContext.stepIdx];
      if (step) {
        items.push(`Warshall W${step.k}: ${step.description}`);
      }
    }
    if (activeTab === 'sql_db' && sqlContext.comparison) {
      items.push(
        `SQL WITH RECURSIVE (${sqlContext.comparison.sql_recursive?.time_ms ?? '?'} ms) vs Python Warshall (${sqlContext.comparison.python_warshall?.time_ms ?? '?'} ms): ${sqlContext.comparison.mathematical_equivalence ? 'Identical closure verified' : 'Check verifier'}.`
      );
    }
    if (activeTab === 'automata' && dsctData?.dfa_analysis) {
      items.push(
        `DFA tape "${dfaSequence}" → final state ${dsctData.dfa_analysis.final_state} (${dsctData.dfa_analysis.is_accepted ? 'ACCEPTED' : 'REJECTED'}).`
      );
    }
    if (activeTab === 'pda' && dsctData?.pda_analysis) {
      items.push(
        `PDA input "${pdaInput}" → ${dsctData.pda_analysis.is_accepted ? 'VALID balanced structure' : `REJECTED (${dsctData.pda_analysis.error_message || 'stack mismatch'})`}.`
      );
    }
    if (currentUser.role === 'viewer') {
      items.push('RBAC active: Viewer role is read-only; write endpoints return HTTP 403 and log RBAC_DENIED.');
    }
    return items;
  }, [
    activeCase.id,
    entities.length,
    relations.length,
    dsctData,
    activePath,
    activeTab,
    relationsContext.stepIdx,
    sqlContext.comparison,
    dfaSequence,
    pdaInput,
    currentUser.role,
  ]);

  const stateMeta = STATE_LABELS[visualState];

  return (
    <aside
      aria-label="Vera Forensic Companion"
      className="fixed bottom-3 right-3 sm:bottom-4 sm:right-4 z-40 print:hidden flex flex-col items-end"
    >
      {/* Expanded Non-Intrusive Companion Panel */}
      {isOpen && (
        <div className="mb-2.5 w-[min(420px,calc(100vw-2rem))] max-h-[min(76vh,640px)] bg-[#0D131F] border border-[#243247] rounded-xl shadow-2xl flex flex-col overflow-hidden text-slate-100">
          {/* Top Character Header */}
          <div className="px-4 py-3 bg-[#0A0F19] border-b border-[#1C2636] flex items-center justify-between gap-3 shrink-0">
            <div className="flex items-center gap-3 min-w-0">
              <CharacterBuddyAvatar state={visualState} size="md" />
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-white tracking-tight">Vera</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className={`text-[11px] font-medium ${stateMeta.color}`}>
                    {stateMeta.label}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 truncate mt-0.5">
                  Forensic Proof Companion
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1 shrink-0">
              <button
                type="button"
                onClick={() => {
                  setIsOpen(false);
                  onOpenFullAiLab();
                }}
                className="h-7 px-2 rounded-md text-[11px] font-medium text-slate-300 hover:text-white hover:bg-[#162033] transition-colors flex items-center gap-1 whitespace-nowrap"
                title="Open full AI Assistant workspace tab"
              >
                <span>AI Lab</span>
                <ArrowUpRight className="w-3 h-3 text-slate-400" />
              </button>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                className="h-7 w-7 rounded-md text-slate-400 hover:text-white hover:bg-[#162033] transition-colors flex items-center justify-center"
                aria-label="Minimize Vera companion"
                title="Minimize companion"
              >
                <ChevronDown className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Live Context Metadata Strip (Unboxed Typography with · separators) */}
          <div className="px-4 py-2 bg-[#080C14] border-b border-[#1C2636] flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-400 shrink-0">
            <span className="text-slate-200 font-medium">{TAB_LABELS[activeTab]}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-300">
              {entities.length}V / {relations.length}E
            </span>
            <span aria-hidden="true">·</span>
            <span className="capitalize">
              Role:{' '}
              <span
                className={
                  currentUser.role === 'viewer'
                    ? 'text-amber-300 font-medium'
                    : currentUser.role === 'admin'
                    ? 'text-indigo-300 font-medium'
                    : 'text-sky-300 font-medium'
                }
              >
                {currentUser.role}
              </span>
            </span>
            {activePath && activeTab === 'graph' && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums text-violet-300">
                  {activePath.source} → {activePath.target} ({activePath.hops}h)
                </span>
              </>
            )}
            {selectedEntity && !activePath && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-sky-300">{selectedEntity.id}</span>
              </>
            )}
          </div>

          {/* Viewer Read-Only Notice inside Panel */}
          {currentUser.role === 'viewer' && (
            <div className="px-4 py-2 bg-[#17130B] border-b border-amber-800/40 flex items-center gap-2 text-[11px] text-amber-200/90 shrink-0">
              <Lock className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>
                Read-only Viewer session active. Vera can explain all proofs and paths, while write mutations remain server-blocked (HTTP 403).
              </span>
            </div>
          )}

          {/* Scrollable Companion Body */}
          <div
            ref={contentScrollRef}
            className="flex-1 overflow-y-auto px-4 py-3.5 space-y-4 min-h-[220px]"
          >
            {/* Context-Aware Quick Action Buttons */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-400">
                  What&apos;s going on here?
                </span>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => handleAskBuddy({ intent: 'explain_screen' })}
                  className="text-[11px] font-medium text-indigo-300 hover:text-indigo-200 disabled:opacity-50 flex items-center gap-1 transition-colors"
                >
                  <Sparkles className="w-3 h-3" />
                  <span>Explain this view</span>
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {quickPrompts.map((qp) => (
                  <button
                    key={qp.label}
                    type="button"
                    disabled={loading}
                    onClick={() =>
                      handleAskBuddy({
                        question: qp.question,
                        intent: qp.intent || 'ask_question',
                      })
                    }
                    className="px-2.5 py-1.5 rounded-lg bg-[#121A2B] hover:bg-[#19243B] border border-[#223049] text-[11px] text-slate-200 font-medium transition-colors disabled:opacity-50 text-left"
                  >
                    {qp.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Loading State */}
            {loading && (
              <div className="py-5 border-t border-[#1C2636] flex items-center gap-3 text-xs text-slate-300">
                <RefreshCw className="w-4 h-4 text-sky-400 animate-spin shrink-0" />
                <div>
                  <p className="font-medium text-slate-100">
                    Reading live context from {TAB_LABELS[activeTab]}...
                  </p>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    Grounding explanation in active entities, timestamps, and deterministic DSCT outputs.
                  </p>
                </div>
              </div>
            )}

            {/* Non-Blocking Error & Deterministic Fallback Snapshot */}
            {!loading && error && (
              <div className="border-t border-[#1C2636] pt-3.5 space-y-3">
                <div className="p-3 rounded-lg bg-[#1A1016] border border-rose-800/60 space-y-2">
                  <div className="flex items-start gap-2 text-xs text-rose-200">
                    <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    <div className="space-y-1 min-w-0">
                      <div className="font-semibold text-rose-100">
                        AI Companion Unavailable ({error.code})
                      </div>
                      <p className="text-[11px] text-rose-200/90 leading-relaxed">
                        {error.message}
                      </p>
                    </div>
                  </div>
                  {error.retryable && lastRequestArgs && (
                    <button
                      type="button"
                      onClick={() => handleAskBuddy(lastRequestArgs)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-rose-950/70 hover:bg-rose-900/70 border border-rose-700/60 text-[11px] font-medium text-rose-100 transition-colors"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Retry AI request</span>
                    </button>
                  )}
                </div>

                {/* Deterministic Local Snapshot (Clearly labeled as non-AI deterministic telemetry) */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-semibold text-slate-300">
                    Deterministic Engine Snapshot (AI Offline)
                  </div>
                  <ul className="space-y-1.5 text-[11px] text-slate-400 leading-relaxed">
                    {deterministicFallbackItems.map((line, i) => (
                      <li key={i} className="font-mono text-[11px] text-slate-300">
                        • {line}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {/* Grounded Companion Response */}
            {!loading && response && (
              <div className="border-t border-[#1C2636] pt-3.5 space-y-4">
                {response.model === 'deterministic-dsct-fallback' && (
                  <div className="px-3 py-2 rounded-lg bg-amber-950/35 border border-amber-700/50 flex items-center justify-between gap-2 text-[11px] text-amber-200">
                    <div className="flex items-center gap-2 min-w-0">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                      <span className="truncate" title="AI service is temporarily rate-limited (HTTP 429). Vera answered using live deterministic DSCT proofs.">
                        Deterministic Proof Mode · AI rate-limited (429)
                      </span>
                    </div>
                    {lastRequestArgs && (
                      <button
                        type="button"
                        onClick={() => handleAskBuddy(lastRequestArgs)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-100 font-medium whitespace-nowrap shrink-0 transition-colors"
                      >
                        <RefreshCw className="w-2.5 h-2.5" />
                        <span>Retry AI</span>
                      </button>
                    )}
                  </div>
                )}

                {/* Headline & Plain-Language Explanation */}
                <div className="space-y-1.5">
                  <h4 className="text-sm font-semibold text-white tracking-tight">
                    {response.headline}
                  </h4>
                  <p className="text-xs text-slate-200 leading-relaxed">
                    {response.whatsGoingOn}
                  </p>
                  {response.featureMechanism && (
                    <p className="text-[11px] text-slate-400 leading-relaxed pt-1">
                      <span className="text-slate-300 font-medium">How it works: </span>
                      {response.featureMechanism}
                    </p>
                  )}
                </div>

                {/* Strictly Observed Evidence */}
                {response.observedEvidence.length > 0 && (
                  <div className="border-t border-[#1C2636] pt-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Observed Evidence</span>
                    </div>
                    <div className="space-y-2.5">
                      {response.observedEvidence.map((obs, idx) => (
                        <div key={idx} className="space-y-1">
                          <p className="text-xs text-slate-200 leading-relaxed">{obs.fact}</p>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-400 font-mono tabular-nums">
                            {obs.citedIds.map((cid) =>
                              entityIdSet.has(cid) ? (
                                <button
                                  key={cid}
                                  type="button"
                                  onClick={() => onJumpToEntity(cid)}
                                  className="text-sky-300 hover:text-sky-200 underline decoration-sky-500/50 underline-offset-2 transition-colors"
                                  title={`Select ${cid} on Evidence Graph`}
                                >
                                  {cid}
                                </button>
                              ) : (
                                <span key={cid} className="text-slate-300">
                                  {cid}
                                </span>
                              )
                            )}
                            {obs.timestamp && obs.timestamp !== 'Not recorded' && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-slate-400">{obs.timestamp}</span>
                              </>
                            )}
                            {obs.sourceModule && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="text-slate-500 font-sans">{obs.sourceModule}</span>
                              </>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Strictly Separated Investigative Hypotheses */}
                {response.investigativeHypotheses.length > 0 && (
                  <div className="border-t border-[#1C2636] pt-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                      <Lightbulb className="w-3.5 h-3.5" />
                      <span>Investigative Hypotheses</span>
                    </div>
                    <div className="space-y-2.5">
                      {response.investigativeHypotheses.map((hyp, idx) => (
                        <div key={idx} className="space-y-1">
                          <div className="flex items-center gap-2 text-[11px] text-slate-400">
                            <span className="font-mono text-amber-300">{hyp.confidence} confidence</span>
                            {hyp.supportingIds.length > 0 && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="font-mono text-slate-300 truncate">
                                  {hyp.supportingIds.join(', ')}
                                </span>
                              </>
                            )}
                          </div>
                          <p className="text-xs text-slate-200 leading-relaxed">{hyp.hypothesis}</p>
                          <p className="text-[11px] text-slate-400 leading-relaxed">
                            <span className="text-slate-300 font-medium">Verify via: </span>
                            {hyp.recommendedVerification}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Follow-Up Question Suggestions */}
                {response.suggestedQuestions.length > 0 && (
                  <div className="border-t border-[#1C2636] pt-3 space-y-1.5">
                    <div className="text-[11px] font-medium text-slate-400">
                      Ask Vera next
                    </div>
                    <div className="flex flex-col gap-1.5">
                      {response.suggestedQuestions.map((sq, idx) => (
                        <button
                          key={idx}
                          type="button"
                          onClick={() => handleAskBuddy({ question: sq, intent: 'ask_question' })}
                          className="text-left text-[11px] text-indigo-300 hover:text-indigo-200 hover:underline transition-colors"
                        >
                          → {sq}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Grounding & Audit Stamp */}
                {lastAudit && (
                  <div className="border-t border-[#1C2636] pt-2.5 flex items-center justify-between gap-2 text-[10px] font-mono tabular-nums text-slate-500">
                    <span className="truncate">
                      Logged · {lastAudit.action} · {lastAudit.actorRole}
                    </span>
                    <button
                      type="button"
                      onClick={onOpenAudit}
                      className="text-slate-400 hover:text-slate-200 inline-flex items-center gap-1 shrink-0 font-sans"
                    >
                      <History className="w-3 h-3" />
                      <span>Audit Log</span>
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Welcome Empty State before First Ask */}
            {!loading && !response && !error && (
              <div className="border-t border-[#1C2636] pt-3.5 space-y-2.5 text-xs text-slate-300">
                <p className="leading-relaxed">
                  I&apos;m <strong className="text-white font-semibold">Vera</strong>. I track your active case, current DSCT module, highlighted graph paths, SQLite/Firestore verifiers, and RBAC session in real time.
                </p>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Pick a prompt above or ask anything about <span className="text-slate-200">{TAB_LABELS[activeTab]}</span>. Every answer cites exact entity IDs and separates observed evidence from hypotheses.
                </p>
                <div className="flex items-center gap-2 text-[11px] text-slate-500 pt-1">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400/80 shrink-0" />
                  <span>Server-side AI · Read-only safe · Audit logged</span>
                </div>
              </div>
            )}
          </div>

          {/* Ask Follow-Up Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!questionInput.trim() || loading) return;
              handleAskBuddy({ question: questionInput.trim(), intent: 'ask_question' });
            }}
            className="p-3 bg-[#0A0F19] border-t border-[#1C2636] flex items-center gap-2 shrink-0"
          >
            <input
              type="text"
              value={questionInput}
              onChange={(e) => setQuestionInput(e.target.value)}
              placeholder={`Ask Vera about ${TAB_LABELS[activeTab]}...`}
              className="flex-1 h-9 px-3 rounded-lg bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 focus:outline-none text-xs text-slate-100 placeholder:text-slate-500"
              maxLength={500}
            />
            <button
              type="submit"
              disabled={loading || !questionInput.trim()}
              className="h-9 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-white text-xs font-medium flex items-center gap-1.5 transition-colors shrink-0"
              aria-label="Send question to Vera"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </form>
        </div>
      )}

      {/* Minimized Corner Toggle vs. Floating Buddy Dock */}
      {isMinimized && !isOpen ? (
        <button
          type="button"
          onClick={() => setIsMinimized(false)}
          className="group flex items-center gap-1.5 p-1.5 pr-2.5 rounded-full bg-[#0D131F]/95 hover:bg-[#141E30] backdrop-blur-sm border border-[#243247] hover:border-indigo-500/60 shadow-2xl transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
          aria-label={`Restore Vera companion bar (${stateMeta.label})`}
          title={`Vera · ${stateMeta.label} (${liveContextWhisper}) — Click to restore companion bar`}
        >
          <CharacterBuddyAvatar state={visualState} size="sm" />
          <span className="text-[11px] font-semibold text-slate-200 group-hover:text-white pr-0.5">
            Vera
          </span>
        </button>
      ) : (
        <div className="flex items-center gap-2 pl-2 pr-2 py-1.5 rounded-xl bg-[#0D131F]/95 backdrop-blur-sm border border-[#243247] shadow-2xl">
          <button
            type="button"
            onClick={() => setIsOpen((v) => !v)}
            className="flex items-center gap-2.5 text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 rounded-lg pr-1"
            aria-expanded={isOpen}
            aria-label={isOpen ? 'Collapse Vera companion panel' : 'Open Vera companion panel'}
            title={`Vera · ${stateMeta.label} — ${liveContextWhisper}`}
          >
            <CharacterBuddyAvatar state={visualState} size="sm" />
            <div className="min-w-0 max-w-[180px] sm:max-w-[225px]">
              <div className="flex items-center gap-1.5 text-xs">
                <span className="font-semibold text-white">Vera</span>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className={`text-[11px] font-medium whitespace-nowrap ${stateMeta.color}`}>
                  {stateMeta.label}
                </span>
              </div>
              <div
                className="text-[11px] text-slate-400 truncate font-mono tabular-nums"
                title={liveContextWhisper}
              >
                {liveContextWhisper}
              </div>
            </div>
          </button>

          <span className="h-6 w-px bg-[#1C2636]" aria-hidden="true" />

          <button
            type="button"
            disabled={loading}
            onClick={() => handleAskBuddy({ intent: 'explain_screen' })}
            className="h-8 px-2.5 rounded-lg bg-[#141E30] hover:bg-[#1C2A42] border border-[#263652] text-xs font-medium text-slate-100 transition-colors whitespace-nowrap flex items-center gap-1.5 disabled:opacity-50"
            title="Ask Vera to explain what is happening on this view"
          >
            {currentUser.role === 'viewer' ? (
              <Eye className="w-3.5 h-3.5 text-amber-400" />
            ) : (
              <Sparkles className="w-3.5 h-3.5 text-indigo-400" />
            )}
            <span>Explain</span>
          </button>

          <button
            type="button"
            onClick={() => setIsOpen((v) => !v)}
            className="h-8 w-8 rounded-lg hover:bg-[#141E30] text-slate-400 hover:text-white flex items-center justify-center transition-colors"
            aria-label={isOpen ? 'Collapse Vera panel' : 'Expand Vera panel'}
            title={isOpen ? 'Collapse Vera panel' : 'Expand Vera panel'}
          >
            {isOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronUp className="w-4 h-4" />}
          </button>

          <button
            type="button"
            onClick={() => {
              setIsOpen(false);
              setIsMinimized(true);
            }}
            className="h-8 w-8 rounded-lg hover:bg-[#141E30] text-slate-400 hover:text-white flex items-center justify-center transition-colors"
            aria-label="Minimize Vera floating bar to corner icon"
            title="Minimize Vera bar to corner icon so lower graph elements stay unobstructed"
          >
            <Minus className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </aside>
  );
};
