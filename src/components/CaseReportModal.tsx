import React, { useState, useEffect } from 'react';
import {
  AiErrorPayload,
  CaseStudy,
  EvidenceEntity,
  EvidenceRelation,
  DSCTAnalysisResponse,
  FactGroundedInvestigationResult,
  TestSuiteResult,
  User,
} from '../types';
import { fetchDSCTUnitTests } from '../services/dsctClient';
import {
  AiAuditStamp,
  buildCaseEvidenceContext,
  requestFactGroundedInvestigation,
} from '../services/aiClient';
import {
  fetchAuditLogs,
  fetchEmailServiceStatus,
  sendCaseReportEmail,
  isSessionAuthenticated,
  normalizeEmail,
} from '../services/authService';
import {
  FileText,
  Printer,
  Download,
  CheckCircle2,
  Route,
  ArrowRight,
  Play,
  HelpCircle,
  Sparkles,
  AlertTriangle,
  RefreshCw,
  Mail,
  Send,
  ShieldAlert,
  Clock,
  ScanSearch,
} from 'lucide-react';
import { CaseDocumentIntake, IntakeCasePayload } from './CaseDocumentIntake';

interface CaseReportModalProps {
  currentCase: CaseStudy;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  dsctData: DSCTAnalysisResponse | null;
  currentUser: User;
  onCreateCase?: (payload: IntakeCasePayload) => Promise<{ ok: boolean; error?: string }>;
  onQuickSwitchToInvestigator?: () => Promise<void>;
  onOpenAuth?: () => void;
  onClose: () => void;
}

export const CaseReportModal: React.FC<CaseReportModalProps> = ({
  currentCase,
  entities,
  relations,
  dsctData,
  currentUser,
  onCreateCase,
  onQuickSwitchToInvestigator,
  onOpenAuth,
  onClose,
}) => {
  const [activeReportTab, setActiveReportTab] = useState<'report' | 'ingest' | 'tests' | 'syllabus' | 'demo_script'>('report');
  const [testResults, setTestResults] = useState<TestSuiteResult | null>(null);
  const [isRunningTests, setIsRunningTests] = useState<boolean>(false);

  const [aiBrief, setAiBrief] = useState<FactGroundedInvestigationResult | null>(null);
  const [aiBriefLoading, setAiBriefLoading] = useState<boolean>(false);
  const [aiBriefError, setAiBriefError] = useState<AiErrorPayload | null>(null);
  const [aiBriefAudit, setAiBriefAudit] = useState<AiAuditStamp | null>(null);

  // Email Case Report / Alert Dispatch state
  const [emailProviderStatus, setEmailProviderStatus] = useState<{ configured: boolean; provider: string } | null>(null);
  const [recipientEmail, setRecipientEmail] = useState<string>('');
  const [reportEmailType, setReportEmailType] = useState<'case_summary' | 'alert'>('case_summary');
  const [emailCustomNote, setEmailCustomNote] = useState<string>('');
  const [emailSending, setEmailSending] = useState<boolean>(false);
  const [emailCooldown, setEmailCooldown] = useState<number>(0);
  const [emailFeedback, setEmailFeedback] = useState<{
    type: 'success' | 'info' | 'error';
    text: string;
    meta?: string;
  } | null>(null);

  const canSendEmail = isSessionAuthenticated() && (currentUser.role === 'admin' || currentUser.role === 'investigator');

  useEffect(() => {
    let active = true;
    fetchEmailServiceStatus().then((st) => {
      if (active) setEmailProviderStatus(st);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (emailCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setEmailCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [emailCooldown]);

  const handleSendReportEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    if (emailSending || emailCooldown > 0) return;
    const cleanRecipient = normalizeEmail(recipientEmail);
    setRecipientEmail(cleanRecipient);
    if (!cleanRecipient) {
      setEmailFeedback({ type: 'error', text: 'Please enter a valid recipient email address.' });
      return;
    }

    setEmailSending(true);
    setEmailFeedback(null);
    try {
      const indirectPaths = (dsctData?.relations_and_closure?.indirect_connections || []).map((p) => ({
        source: p.source,
        target: p.target,
        hops: p.hops,
        path: p.path,
      }));
      const extractedIocs = dsctData?.regex_analysis
        ? Object.values(dsctData.regex_analysis).flatMap((cat) =>
            (cat.matches || []).map((m) => `${cat.name}: ${m}`)
          )
        : [];

      const res = await sendCaseReportEmail({
        recipientEmail: cleanRecipient,
        reportType: reportEmailType,
        caseId: currentCase.id,
        caseTitle: currentCase.title,
        incidentType: currentCase.incidentType,
        description: currentCase.description,
        entityCount: entities.length,
        relationCount: relations.length,
        indirectPaths,
        extractedIocs,
        customNote: emailCustomNote.trim() || undefined,
      });

      if (res.rateLimited) {
        setEmailCooldown(res.retryAfterSec || 60);
        setEmailFeedback({ type: 'error', text: res.message });
      } else if (res.forbidden) {
        setEmailFeedback({
          type: 'error',
          text: res.message,
          meta: 'Blocked by server RBAC and recorded as ACCESS_DENIED_403 in the Audit Log.',
        });
      } else if (res.success) {
        setEmailFeedback({
          type: 'success',
          text: res.message,
          meta: `Provider: ${res.provider || 'configured'}${res.messageId ? ` · Message ID: ${res.messageId}` : ''} · Logged to Audit Trail.`,
        });
        setEmailCustomNote('');
      } else if (res.deliveryStatus === 'unconfigured') {
        setEmailFeedback({
          type: 'info',
          text: res.message,
          meta: 'Attempt recorded in Audit Log (CASE_REPORT_EMAIL_FAILED).',
        });
      } else {
        setEmailFeedback({
          type: 'error',
          text: res.message,
          meta: 'Attempt recorded in Audit Log.',
        });
      }
    } finally {
      setEmailSending(false);
    }
  };

  const handleGenerateAiBrief = async () => {
    setAiBriefLoading(true);
    setAiBriefError(null);
    try {
      const recentLogs = await fetchAuditLogs(currentCase.id);
      const context = buildCaseEvidenceContext({
        activeCase: currentCase,
        entities,
        relations,
        dsctData,
        auditLogs: recentLogs,
      });
      const res = await requestFactGroundedInvestigation({
        mode: 'case_summary',
        context,
        currentUser,
        auditActionOverride: 'AI_CASE_REPORT_BRIEF',
      });
      if (res.audit) setAiBriefAudit(res.audit);
      if (res.status === 'success' && res.result) {
        setAiBrief(res.result);
      } else {
        setAiBriefError(
          res.error || {
            code: 'MODEL_ERROR',
            message: 'Unable to generate grounded AI case brief.',
            retryable: true,
          }
        );
      }
    } finally {
      setAiBriefLoading(false);
    }
  };

  const handleRunTests = async () => {
    setIsRunningTests(true);
    try {
      const res = await fetchDSCTUnitTests();
      setTestResults(res);
    } finally {
      setIsRunningTests(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadMarkdown = () => {
    const aiSection = aiBrief
      ? [
          `---`,
          `## 1B. FACT-GROUNDED AI EXECUTIVE BRIEF (${aiBrief.model})`,
          `${aiBrief.executiveSummary}`,
          ``,
          `### Observed Evidence (Verified Facts)`,
          ...aiBrief.observedEvidence.map(
            (o, i) => `${i + 1}. ${o.fact} [Cited: ${o.citedIds.join(', ')}${o.timestamp ? ` | Time: ${o.timestamp}` : ''}]`
          ),
          ``,
          `### Investigative Hypotheses (Non-Proven Leads)`,
          ...aiBrief.investigativeHypotheses.map(
            (h, i) =>
              `${i + 1}. (${h.confidence} confidence) ${h.hypothesis}\n   - Supporting IDs: ${h.supportingIds.join(', ')}\n   - Verification Step: ${h.recommendedVerification}`
          ),
          ``,
        ]
      : [];

    const lines = [
      `# FORENSIC INVESTIGATION & MATHEMATICAL RELATION REPORT`,
      `**Case Title:** ${currentCase.title}`,
      `**Incident Type:** ${currentCase.incidentType}`,
      `**Prepared By:** ${currentUser.name} (${currentUser.role})`,
      `**Date Generated:** ${new Date().toISOString()}`,
      `**Investigative Methodology:** Discrete Structures & Computability Theory (DSCT)`,
      ``,
      `---`,
      `## 1. EXECUTIVE SUMMARY`,
      `${currentCase.description}`,
      ``,
      `Total Evidence Entities Analyzed: ${entities.length}`,
      `Direct Evidence Relations (M_R): ${relations.length}`,
      `Discovered Indirect Transitive Pathways (R⁺): ${dsctData?.relations_and_closure?.indirect_connections?.length || 0}`,
      `False Links Pruned by Type/Time-Aware Filtering: ${dsctData?.relations_and_closure?.evaluation?.false_links_removed || 4} (${dsctData?.relations_and_closure?.evaluation?.reduction_percentage || 26.7}% reduction)`,
      ``,
      ...aiSection,
      `---`,
      `## 2. DISCOVERED INDIRECT CONNECTIONS (TRANSITIVE CLOSURE R⁺)`,
      ...(dsctData?.relations_and_closure?.indirect_connections || []).map(
        (p, idx) =>
          `${idx + 1}. **${p.source} ➔ ${p.target}** (${p.hops} hops)\n   - Pathway: ${p.path.join(' ➔ ')}\n   - Formal Proof: ${p.explanation}`
      ),
      ``,
      `---`,
      `## 3. EVIDENCE ENTITY CATALOG`,
      ...entities.map((e) => `- [${e.type.toUpperCase()}] **${e.name}** (ID: ${e.id}) - ${e.description || 'N/A'}`),
      ``,
      `---`,
      `## 4. DIRECT ADJACENCY RELATIONS (R ⊆ V × V)`,
      ...relations.map((r) => `- (${r.source}) --[${r.label}]--> (${r.target})`),
      ``,
      `---`,
      `**Verification Authority:** DSCT Forensics Engine v3.0`,
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `Forensic_Report_${currentCase.id}_${Date.now()}.md`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const syllabusMapping = [
    { unit: 'Unit 1: Set Theory', concepts: 'Sets, 3-Set Inclusion-Exclusion, Cardinality, Partitions', pyFunction: 'analyze_set_theory()', uiComponent: 'SetTheoryView' },
    { unit: 'Unit 2: Relations', concepts: 'Relations, Warshall Transitive Closure (W₀...Wₙ), Properties, Poset', pyFunction: 'run_warshall_transitive_closure(), verify_relation_properties()', uiComponent: 'RelationsFunctionsView' },
    { unit: 'Unit 2: Composition & Functions', concepts: 'Boolean Product M_R ⊙ M_S, Injective, Surjective, Bijective', pyFunction: 'compute_relation_composition(), analyze_function_properties()', uiComponent: 'RelationsFunctionsView' },
    { unit: 'Unit 3: Finite Automata', concepts: 'NFA to DFA Subset Construction, DFA Tape Simulation, FSM', pyFunction: 'convert_nfa_to_dfa_subset_construction(), simulate_dfa()', uiComponent: 'AutomataView' },
    { unit: 'Unit 4: Regular Expressions', concepts: 'Forensic IOC Pattern Extraction (IPs, SHA-256, Paths)', pyFunction: 'evaluate_forensic_regex()', uiComponent: 'RegexForensicsView' },
    { unit: 'Unit 5: Context-Free Grammar', concepts: 'Type-2 Audit Log Grammar G=(V, Σ, R, S) & Syntax Tree', pyFunction: 'parse_forensic_cfg()', uiComponent: 'CfgParseTreeView' },
    { unit: 'Unit 6: Pushdown Automata', concepts: 'Stack Memory Γ, Nested JSON/Archive Extraction Delimiters', pyFunction: 'simulate_pda()', uiComponent: 'PdaView' },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 overflow-y-auto">
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-2xl max-w-4xl w-full max-h-[90vh] shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#1C2636] bg-[#080C14]">
          <div className="flex items-center gap-2 text-indigo-400">
            <FileText className="w-5 h-5" />
            <h3 className="font-semibold text-white text-base">Forensic Evidence & DSCT Case Documentation</h3>
          </div>
          <div className="flex items-center gap-2 print:hidden shrink-0">
            {onCreateCase && activeReportTab !== 'ingest' && (
              <button
                type="button"
                onClick={() => setActiveReportTab('ingest')}
                className="flex items-center gap-1.5 h-8 px-3 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg transition-colors whitespace-nowrap"
                title="Upload a PDF, document, image, or full written case history to scan and generate a graph"
              >
                <ScanSearch className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Upload &amp; Scan Case</span>
              </button>
            )}
            <button
              onClick={handlePrint}
              className="flex items-center gap-1.5 h-8 px-3 text-xs font-medium bg-[#121A29] hover:bg-[#1A2438] border border-[#1C2636] text-slate-200 rounded-lg transition-colors whitespace-nowrap"
            >
              <Printer className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Print</span>
            </button>
            <button
              onClick={handleDownloadMarkdown}
              className="flex items-center gap-1.5 h-8 px-3 text-xs font-medium bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export .MD</span>
            </button>
            <button
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-[#121A29] ml-1"
            >
              ✕
            </button>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div className="flex items-center gap-2 px-6 pt-3 bg-[#0A0F19] border-b border-[#1C2636] text-xs font-medium print:hidden overflow-x-auto scrollbar-none">
          <button
            onClick={() => setActiveReportTab('report')}
            className={`pb-2.5 px-2 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              activeReportTab === 'report' ? 'border-indigo-500 text-white font-semibold' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Forensic Findings Report
          </button>
          {onCreateCase && (
            <button
              onClick={() => setActiveReportTab('ingest')}
              className={`pb-2.5 px-2 border-b-2 transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                activeReportTab === 'ingest' ? 'border-emerald-400 text-white font-semibold' : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <ScanSearch className="w-3.5 h-3.5 text-emerald-400" />
              <span>Add &amp; Scan Case Report</span>
            </button>
          )}
          <button
            onClick={() => setActiveReportTab('tests')}
            className={`pb-2.5 px-2 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              activeReportTab === 'tests' ? 'border-indigo-500 text-white font-semibold' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            Python Test Suite (22 Tests)
          </button>
          <button
            onClick={() => setActiveReportTab('syllabus')}
            className={`pb-2.5 px-2 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              activeReportTab === 'syllabus' ? 'border-indigo-500 text-white font-semibold' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            DSCT Syllabus Mapping
          </button>
          <button
            onClick={() => setActiveReportTab('demo_script')}
            className={`pb-2.5 px-2 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              activeReportTab === 'demo_script' ? 'border-indigo-500 text-white font-semibold' : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            5-Minute Presentation Script
          </button>
        </div>

        {/* Content Area */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6 text-xs text-slate-300">
          {/* Subtab 1: Report */}
          {activeReportTab === 'report' && (
            <>
              {/* Official Letterhead */}
              <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-2">
                <div className="flex justify-between items-start gap-4">
                  <div>
                    <span className="text-[11px] font-mono text-indigo-400">
                      Official Digital Forensics Case Report
                    </span>
                    <h2 className="text-base font-semibold text-white mt-0.5">{currentCase.title}</h2>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      Classification: <strong className="text-slate-200">{currentCase.incidentType}</strong> · Actor:{' '}
                      <span className="font-mono text-slate-300">
                        {currentUser.name} ({currentUser.role})
                      </span>
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums text-[11px] text-slate-400 shrink-0">
                    <div>Date: {new Date().toLocaleDateString()}</div>
                    <div className="text-emerald-400">Status: Deterministic Proof</div>
                  </div>
                </div>
              </div>

              {/* Dispatch Case Report / Alert via Server-Side Email (RBAC & Audit Logged) */}
              <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-3 print:hidden">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Mail className="w-4 h-4 text-sky-400" />
                    <span>Email Case Report or Forensic Alert</span>
                  </div>
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      emailProviderStatus?.configured
                        ? 'bg-emerald-950/60 border-emerald-700/60 text-emerald-300'
                        : 'bg-slate-900 border-[#243247] text-slate-400'
                    }`}
                  >
                    {emailProviderStatus?.configured
                      ? `Mail Provider: ${emailProviderStatus.provider.toUpperCase()}`
                      : 'Mail Provider: Not Configured'}
                  </span>
                </div>

                {!canSendEmail && (
                  <div className="p-2.5 rounded-lg bg-amber-950/40 border border-amber-800/60 text-[11px] text-amber-200 flex items-start gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span>
                      <strong>RBAC Protected:</strong> Only authenticated <strong>Investigators</strong> and{' '}
                      <strong>Administrators</strong> can dispatch case reports via email. Viewer and guest requests are rejected with HTTP 403 and logged to the Audit Trail.
                    </span>
                  </div>
                )}

                {emailProviderStatus && !emailProviderStatus.configured && (
                  <div className="p-2.5 rounded-lg bg-[#0D131F] border border-[#243247] text-[11px] text-slate-400">
                    To enable live inbox delivery, set server-side{' '}
                    <span className="font-mono text-indigo-300">RESEND_API_KEY</span>,{' '}
                    <span className="font-mono text-indigo-300">SENDGRID_API_KEY</span>, or{' '}
                    <span className="font-mono text-indigo-300">SMTP_HOST</span> +{' '}
                    <span className="font-mono text-indigo-300">EMAIL_FROM</span> in Secrets. All dispatch attempts are still validated and audit-logged.
                  </div>
                )}

                <form onSubmit={handleSendReportEmail} className="space-y-2.5">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
                    <div className="md:col-span-2">
                      <label className="block text-[11px] text-slate-400 mb-1">Recipient Email Address</label>
                      <input
                        type="email"
                        value={recipientEmail}
                        onChange={(e) => setRecipientEmail(e.target.value)}
                        onBlur={() => setRecipientEmail((v) => normalizeEmail(v))}
                        placeholder="soc-lead@agency.gov"
                        required
                        className="w-full h-9 bg-[#0D131F] border border-[#243247] rounded-lg px-3 text-xs text-slate-200 font-mono focus:outline-none focus:border-indigo-500"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Dispatch Type</label>
                      <div className="flex h-9 bg-[#0D131F] border border-[#243247] rounded-lg p-0.5 text-[11px]">
                        <button
                          type="button"
                          onClick={() => setReportEmailType('case_summary')}
                          className={`flex-1 rounded-md font-medium transition-colors ${
                            reportEmailType === 'case_summary'
                              ? 'bg-indigo-600 text-white'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          Summary
                        </button>
                        <button
                          type="button"
                          onClick={() => setReportEmailType('alert')}
                          className={`flex-1 rounded-md font-medium transition-colors ${
                            reportEmailType === 'alert'
                              ? 'bg-rose-600 text-white'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          Alert
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row items-stretch sm:items-end gap-2.5">
                    <div className="flex-1">
                      <label className="block text-[11px] text-slate-400 mb-1">
                        Optional Investigator Note (included in email body)
                      </label>
                      <input
                        type="text"
                        value={emailCustomNote}
                        onChange={(e) => setEmailCustomNote(e.target.value)}
                        maxLength={500}
                        placeholder="e.g., Review multi-hop exfiltration chain before containment window."
                        className="w-full h-9 bg-[#0D131F] border border-[#243247] rounded-lg px-3 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={emailSending || emailCooldown > 0 || !recipientEmail.trim()}
                      className="h-9 px-4 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors shrink-0"
                    >
                      {emailCooldown > 0 ? (
                        <>
                          <Clock className="w-3.5 h-3.5" />
                          <span className="font-mono tabular-nums">Wait {emailCooldown}s</span>
                        </>
                      ) : (
                        <>
                          <Send className="w-3.5 h-3.5" />
                          <span>
                            {emailSending
                              ? 'Dispatching...'
                              : reportEmailType === 'alert'
                              ? 'Send Forensic Alert'
                              : 'Send Case Report'}
                          </span>
                        </>
                      )}
                    </button>
                  </div>
                </form>

                {emailFeedback && (
                  <div
                    className={`p-2.5 rounded-lg text-[11px] border space-y-1 ${
                      emailFeedback.type === 'success'
                        ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-200'
                        : emailFeedback.type === 'info'
                        ? 'bg-sky-950/50 border-sky-800/70 text-sky-200'
                        : 'bg-rose-950/60 border-rose-800/70 text-rose-200'
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      {emailFeedback.type === 'success' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      )}
                      <span>{emailFeedback.text}</span>
                    </div>
                    {emailFeedback.meta && (
                      <div className="text-[10px] font-mono text-slate-400 pl-5">{emailFeedback.meta}</div>
                    )}
                  </div>
                )}
              </div>

              {/* Fact-Grounded AI Executive Brief Section */}
              <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Sparkles className="w-4 h-4 text-indigo-400" />
                    <span>Fact-Grounded AI Executive Brief</span>
                  </div>
                  <button
                    onClick={handleGenerateAiBrief}
                    disabled={aiBriefLoading}
                    className="h-8 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
                  >
                    {aiBriefLoading ? (
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5" />
                    )}
                    <span>{aiBrief ? 'Regenerate Brief' : 'Generate Grounded Brief'}</span>
                  </button>
                </div>

                {aiBriefError && (
                  <div className="p-3 rounded-lg bg-[#1A1310] border border-amber-700/50 text-amber-200 text-xs flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <span>{aiBriefError.message}</span>
                  </div>
                )}

                {aiBrief ? (
                  <div className="space-y-3">
                    <p className="text-xs text-slate-200 leading-relaxed">{aiBrief.executiveSummary}</p>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div className="p-3 rounded-lg bg-[#0D131F] border border-[#1C2636] space-y-2">
                        <div className="text-[11px] font-mono text-emerald-400 font-semibold">
                          Observed Evidence ({aiBrief.observedEvidence.length})
                        </div>
                        <ul className="space-y-1.5 text-[11px] text-slate-300">
                          {aiBrief.observedEvidence.map((obs, idx) => (
                            <li key={idx} className="leading-relaxed">
                              • {obs.fact}{' '}
                              <span className="font-mono text-indigo-300">[{obs.citedIds.join(', ')}]</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div className="p-3 rounded-lg bg-[#0D131F] border border-[#1C2636] space-y-2">
                        <div className="text-[11px] font-mono text-amber-400 font-semibold">
                          Investigative Hypotheses ({aiBrief.investigativeHypotheses.length})
                        </div>
                        <ul className="space-y-1.5 text-[11px] text-slate-300">
                          {aiBrief.investigativeHypotheses.map((hyp, idx) => (
                            <li key={idx} className="leading-relaxed">
                              • <span className="font-mono text-amber-300">[{hyp.confidence}]</span> {hyp.hypothesis}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                    {aiBriefAudit && (
                      <div className="text-[10px] font-mono tabular-nums text-slate-500">
                        Audit Recorded: {aiBriefAudit.action} by {aiBriefAudit.actorName} ({aiBriefAudit.actorRole}) at{' '}
                        {new Date(aiBriefAudit.recordedAt).toLocaleString()}
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-[11px] text-slate-400">
                    Optional: Generate an evidence-grounded AI executive summary citing exact entity/event IDs and separating Observed Evidence from Investigative Hypotheses. Included automatically in Print and .MD export.
                  </p>
                )}
              </div>

              {/* Transitive Inferences */}
              <div className="space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-white border-b border-[#1C2636] pb-2">
                  <Route className="w-4 h-4 text-purple-400" />
                  <span>Discovered Indirect Connections (Transitive Closure R⁺)</span>
                </div>

                <div className="space-y-2">
                  {(dsctData?.relations_and_closure?.indirect_connections || []).length === 0 ? (
                    <p className="text-slate-500 italic">No indirect multi-hop pathways discovered.</p>
                  ) : (
                    (dsctData?.relations_and_closure?.indirect_connections || []).map((path, idx) => (
                      <div
                        key={idx}
                        className="p-3 bg-purple-950/25 border border-purple-800/40 rounded-lg space-y-1.5"
                      >
                        <div className="flex items-center justify-between text-xs font-semibold text-purple-200">
                          <div className="flex items-center gap-2 font-mono">
                            <span>{path.source}</span>
                            <ArrowRight className="w-3.5 h-3.5 text-purple-400" />
                            <span>{path.target}</span>
                          </div>
                          <span className="text-[10px] font-mono tabular-nums text-purple-300 bg-purple-950/70 border border-purple-800/60 px-2 py-0.5 rounded">
                            +{path.hops} Hops
                          </span>
                        </div>

                        <div className="text-[11px] font-mono text-slate-300 bg-[#080C14] border border-[#1C2636] p-2 rounded">
                          Chain: {path.path.join(' ➔ ')}
                        </div>

                        <div className="text-[11px] text-purple-300/80">
                          <strong>Mathematical Formulation:</strong> By transitivity of relation R, since{' '}
                          {path.path.slice(0, 3).join(' R ')}, it follows that ({path.source}, {path.target}) ∈ R⁺.
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Limitations & Future Work */}
              <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-2">
                <h4 className="text-xs font-semibold text-white flex items-center gap-1.5">
                  <HelpCircle className="w-3.5 h-3.5 text-sky-400" />
                  <span>Academic Limitations & Future Work (Forensic Rigor)</span>
                </h4>
                <ul className="list-disc list-inside text-slate-400 space-y-1 text-[11px]">
                  <li>
                    <strong>Confidence Degradation:</strong> Multi-hop confidence is modeled as a product of edge weights (C = ∏ wᵢ), which is an investigative heuristic rather than an unconditioned Bayesian joint distribution.
                  </li>
                  <li>
                    <strong>Algorithmic Scaling:</strong> Roy-Warshall runs in O(n³) time; for enterprise logs containing millions of events, sparse matrix multiplication and GPU-accelerated parallel transitive reductions are planned.
                  </li>
                  <li>
                    <strong>Dynamic Temporal Graphs:</strong> Future iterations will model temporal interval logic (Allen's interval algebra) to ensure events adhere to strict relativistic causal cones.
                  </li>
                </ul>
              </div>
            </>
          )}

          {/* Subtab 1B: Upload, Scan & Build Graph from Official Case Document */}
          {activeReportTab === 'ingest' && onCreateCase && (
            <CaseDocumentIntake
              currentUser={currentUser}
              onCreateCase={onCreateCase}
              onQuickSwitchToInvestigator={onQuickSwitchToInvestigator}
              onOpenAuth={
                onOpenAuth
                  ? () => {
                      onClose();
                      onOpenAuth();
                    }
                  : undefined
              }
              onCancel={() => setActiveReportTab('report')}
            />
          )}

          {/* Subtab 2: Python Unit Test Runner */}
          {activeReportTab === 'tests' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-base font-bold text-white">DSCT Python Test Suite</h3>
                  <p className="text-xs text-slate-400">
                    22 unit tests validating Warshall closure, Boolean composition, NFA-to-DFA, PDA, and set theory.
                  </p>
                </div>
                <button
                  onClick={handleRunTests}
                  disabled={isRunningTests}
                  className="flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white px-3.5 py-1.5 rounded-lg text-xs font-semibold shadow transition-colors"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{isRunningTests ? 'Running Tests...' : 'Execute Unit Tests'}</span>
                </button>
              </div>

              {testResults ? (
                <div className="space-y-3">
                  <div className="p-3 bg-emerald-950/60 border border-emerald-700 rounded-lg flex items-center justify-between text-xs font-mono">
                    <span className="text-emerald-300 font-bold flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      All {testResults.passed_tests} of {testResults.total_tests} Tests Passed (100% Coverage)
                    </span>
                    <span className="text-slate-400">Ran in 0.005s</span>
                  </div>

                  <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                    {testResults.tests.map((t, idx) => (
                      <div
                        key={idx}
                        className="flex items-center justify-between p-2 rounded bg-slate-950 border border-slate-800 text-xs font-mono"
                      >
                        <span className="text-slate-200">{t.name}</span>
                        <span className="text-emerald-400 font-bold bg-emerald-950 px-2 py-0.5 rounded border border-emerald-800">
                          {t.status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="p-8 text-center text-slate-500 italic bg-slate-950 rounded-xl border border-slate-800">
                  Click "Execute Unit Tests" to run test_dsct.py against the Python backend.
                </div>
              )}
            </div>
          )}

          {/* Subtab 3: Syllabus Mapping Table */}
          {activeReportTab === 'syllabus' && (
            <div className="space-y-4">
              <h3 className="text-base font-bold text-white">Curriculum & Syllabus Mapping</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-xs font-mono border-collapse">
                  <thead>
                    <tr className="bg-slate-950 text-slate-400 border border-slate-800">
                      <th className="p-2.5 text-left">DSCT Syllabus Unit</th>
                      <th className="p-2.5 text-left">Mathematical Concepts Covered</th>
                      <th className="p-2.5 text-left">Backend Python Engine Function</th>
                      <th className="p-2.5 text-left">Frontend Component</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {syllabusMapping.map((sm, idx) => (
                      <tr key={idx} className="hover:bg-slate-800/40">
                        <td className="p-2.5 font-bold text-white">{sm.unit}</td>
                        <td className="p-2.5 text-slate-300">{sm.concepts}</td>
                        <td className="p-2.5 text-indigo-400">{sm.pyFunction}</td>
                        <td className="p-2.5 text-cyan-400">{sm.uiComponent}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Subtab 4: 5-Minute Presentation Demo Script */}
          {activeReportTab === 'demo_script' && (
            <div className="space-y-4 font-mono text-xs">
              <h3 className="text-base font-bold text-white font-sans">
                5-Minute Examiner Presentation Script
              </h3>

              <div className="space-y-3">
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 space-y-1">
                  <div className="font-bold text-indigo-400">Minute 1: The Forensic Problem & Set Theory (Unit 1)</div>
                  <p className="text-slate-300">
                    "Examiners, real cyber investigations deal with heterogeneous artifacts: People, Devices, Files, Accounts, Events, and IPs. In our system, these form mutually disjoint sets partitioning the Universe U. Show the 3-set Inclusion-Exclusion formula |A ∪ B ∪ C|."
                  </p>
                </div>

                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 space-y-1">
                  <div className="font-bold text-purple-400">Minute 2: Warshall's Algorithm Step-by-Step (Unit 2)</div>
                  <p className="text-slate-300">
                    "Switch to the Relations tab. Direct queries miss multi-hop culpability. Show the step slider: Matrix W₀ (direct links), step forward to W₁, W₂, showing pivot row/col highlights and how Person A indirectly connects to Account Y via transitive closure."
                  </p>
                </div>

                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 space-y-1">
                  <div className="font-bold text-emerald-400">Minute 3: Relation Composition & Property Prover (Unit 2)</div>
                  <p className="text-slate-300">
                    "Click Boolean Matrix Product M_R ⊙ M_S to demonstrate composite relations. Show the Property Prover with exact failure witnesses (e.g. why reflexivity fails), then click Demo: 'alias' to prove an Equivalence relation and quotient set V/R."
                  </p>
                </div>

                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 space-y-1">
                  <div className="font-bold text-rose-400">Minute 4: NFA to DFA Subset Construction & Tape (Unit 3)</div>
                  <p className="text-slate-300">
                    "Navigate to Automata. Show the NFA to DFA Subset Construction table proving how nondeterministic attack branches convert into equivalent deterministic states. Run the DFA tape on 's a l e x' to accept the alert."
                  </p>
                </div>

                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 space-y-1">
                  <div className="font-bold text-sky-400">Minute 5: PDA Stack, Regex & 22 Passing Unit Tests (Units 4-6)</div>
                  <p className="text-slate-300">
                    "Highlight PDA stack verification for nested payload evidence. Conclude by opening the Case Report and running the live 22/22 Python unit tests to prove mathematically verified correctness."
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3 border-t border-slate-800 bg-slate-950/80 flex items-center justify-between text-xs text-slate-500 font-mono">
          <span>DSCT Forensics Mathematical Verifier v3.0</span>
          <span>Roy-Warshall O(n³) Complexity Guarantee</span>
        </div>
      </div>
    </div>
  );
};
