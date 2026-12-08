import React, { useState, useEffect, useMemo } from 'react';
import { DFAAnalysis, NfaToDfaData, EvidenceEntity, DsctGraphHighlight } from '../types';
import {
  Cpu,
  RotateCcw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ArrowRight,
  ShieldAlert,
  GitMerge,
  SkipBack,
  SkipForward,
  Network,
} from 'lucide-react';

interface AutomataViewProps {
  dfaData: DFAAnalysis;
  nfaToDfaData?: NfaToDfaData;
  entities?: EvidenceEntity[];
  onRunSequence: (sequence: string) => void;
  onHighlightOnGraph?: (highlight: DsctGraphHighlight) => void;
}

const VALID_ALPHABET = new Set(['s', 'a', 'l', 'e', 'x']);

export const AutomataView: React.FC<AutomataViewProps> = ({
  dfaData,
  nfaToDfaData,
  entities = [],
  onRunSequence,
  onHighlightOnGraph,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<'dfa' | 'subset_construction' | 'workflow'>('dfa');
  const [customSequence, setCustomSequence] = useState(dfaData.input_sequence.join(' '));
  const [playbackStep, setPlaybackStep] = useState<number>(Math.max(0, dfaData.execution_trace.length - 1));

  const trace = dfaData.execution_trace || [];

  // Keep input and playback synced to latest server evaluation
  useEffect(() => {
    setCustomSequence(dfaData.input_sequence.join(' '));
    setPlaybackStep(Math.max(0, (dfaData.execution_trace || []).length - 1));
  }, [dfaData]);

  const safeStep = Math.min(playbackStep, Math.max(0, trace.length - 1));
  const currentTraceStep = trace[safeStep] || trace[trace.length - 1];
  const prevTraceStep = safeStep > 0 ? trace[safeStep - 1] : null;
  const isAtFinalStep = safeStep >= Math.max(0, trace.length - 1);

  const invalidSymbols = useMemo(
    () =>
      customSequence
        .trim()
        .split(/\s+/)
        .filter((tok) => tok.length > 0 && !VALID_ALPHABET.has(tok.toLowerCase())),
    [customSequence]
  );

  const presets = [
    {
      label: 'Full APT Breach',
      seq: 's a l e x',
      desc: 'Scan → AuthFail → Login → Exploit → Exfiltrate',
      expected: 'Accept',
    },
    {
      label: 'Immediate Credential Abuse',
      seq: 'l e x',
      desc: 'Direct credential login → Exploit → Exfiltrate',
      expected: 'Accept',
    },
    {
      label: 'Brute-force without Exploit',
      seq: 's a a a',
      desc: 'Port scan followed by repeated auth failures only',
      expected: 'Reject',
    },
    {
      label: 'Benign Scanning Noise',
      seq: 's s s',
      desc: 'Perimeter port scanning without authentication',
      expected: 'Reject',
    },
  ];

  const handleApplyPreset = (seq: string) => {
    setCustomSequence(seq);
    onRunSequence(seq);
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onRunSequence(customSequence);
  };

  const rejectionReason = useMemo(() => {
    if (dfaData.is_accepted) return null;
    if (invalidSymbols.length > 0) {
      return `Input contains unrecognized symbol(s) outside Σ = {s, a, l, e, x}: ${invalidSymbols.join(', ')}.`;
    }
    const finalState = dfaData.final_state || 'q0';
    const acceptStates = (dfaData.formal_definition?.F || []).join(', ');
    if (dfaData.input_sequence.length === 0) {
      return `Empty tape stayed in start state ${finalState} ∉ F ({${acceptStates}}).`;
    }
    return `Tape halted in non-accepting state ${finalState} ∉ F ({${acceptStates}}). A full breach sequence requires reaching an accepting state via exploit ('e') and exfiltration ('x').`;
  }, [dfaData, invalidSymbols]);

  const workflowStates = [
    { id: 'S0', name: 'Initial Incident Alert', desc: 'Triage ticket opened; volatile network traffic logged' },
    { id: 'S1', name: 'Evidence Seizure', desc: 'Physical & logical devices placed in evidence bags' },
    { id: 'S2', name: 'Chain of Custody Verified', desc: 'Cryptographic SHA-256 hashes matched with log receipts' },
    { id: 'S3', name: 'Forensic Acquisition', desc: 'Bit-stream image created with write-blockers' },
    { id: 'S4', name: 'Entity & Relation Modeling', desc: 'Artifacts parsed into DSCT sets and binary relations' },
    { id: 'S5', name: 'Transitive Correlation', desc: 'Warshall algorithm executed to uncover indirect links' },
    { id: 'S6', name: 'Court-Ready Case Presentation', desc: 'Admissible proof generated with formal mathematical records' },
  ];

  const subsetRows = nfaToDfaData?.subset_construction_table || [
    { dfa_state: 'D0', nfa_subset: ['n0'], is_accept: false, transitions: { scan: 'D1', exploit: 'D0' } },
    { dfa_state: 'D1', nfa_subset: ['n0', 'n1'], is_accept: false, transitions: { scan: 'D1', exploit: 'D2' } },
    { dfa_state: 'D2', nfa_subset: ['n0', 'n2'], is_accept: false, transitions: { scan: 'D1', exploit: 'D3' } },
    { dfa_state: 'D3', nfa_subset: ['n0', 'n3'], is_accept: true, transitions: { scan: 'D3', exploit: 'D3' } },
  ];

  const activeSymbol = currentTraceStep?.symbol?.toLowerCase();
  const transitionSourceState = prevTraceStep?.state || null;

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unit Header */}
      <div className="pb-4 border-b border-[#1C2636] flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-rose-400 font-mono">
            <Cpu className="w-3.5 h-3.5" />
            <span>DSCT Unit 3 · Finite Automata &amp; Nondeterminism (NFA → DFA)</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-white mt-1.5">
            Attack Sequence DFA &amp; Classical NFA-to-DFA Subset Construction
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
            Nondeterministic Finite Automata (NFA) allow parallel attack branches. Using classical{' '}
            <strong className="text-slate-200 font-medium">Subset Construction (Powerset Algorithm)</strong>, an NFA is
            determinized into an equivalent DFA where each state represents a subset of NFA states.
          </p>
        </div>

        {onHighlightOnGraph && (
          <button
            type="button"
            onClick={() => {
              const symbolTypeMap: Record<string, EvidenceEntity['type'][]> = {
                s: ['ip', 'device'],
                a: ['account', 'person'],
                l: ['person', 'account', 'device'],
                e: ['file', 'device', 'event'],
                x: ['event', 'ip', 'account'],
              };
              const targetTypes =
                activeSymbol && symbolTypeMap[activeSymbol]
                  ? symbolTypeMap[activeSymbol]
                  : ['event', 'ip', 'file', 'person'];
              const matched = entities
                .filter((e) => targetTypes.includes(e.type))
                .map((e) => e.id);
              onHighlightOnGraph({
                unit: 'U3',
                title: `DFA Step ${safeStep} · State ${currentTraceStep?.state || dfaData.final_state} (${
                  dfaData.is_accepted ? 'ACCEPT' : 'REJECT'
                })`,
                subtitle: `Tape symbol '${activeSymbol || 'init'}' mapped to ${targetTypes.join('/')} artifacts in active case`,
                accent: 'indigo',
                nodeIds: matched.length > 0 ? matched : entities.map((e) => e.id),
              });
            }}
            className="flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 self-start lg:self-end"
          >
            <Network className="w-3.5 h-3.5 text-rose-400" />
            <span>Highlight DFA Step on Graph</span>
          </button>
        )}
      </div>

      {/* Scrollable Single-Line Sub-Tabs */}
      <div className="overflow-x-auto max-w-full pb-1">
        <div className="inline-flex items-center gap-1 bg-[#0D131F] p-1 rounded-lg border border-[#1C2636]">
          {[
            { id: 'dfa' as const, label: 'Intrusion Detection DFA Tape' },
            { id: 'subset_construction' as const, label: 'NFA → DFA Subset Construction' },
            { id: 'workflow' as const, label: 'Investigation Workflow FSM' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubTab(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 ${
                activeSubTab === tab.id
                  ? 'bg-[#1A2438] text-white border-[#2E3F5C]'
                  : 'text-slate-400 hover:text-slate-200 border-transparent'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Subtab 1: DFA Tape Simulation */}
      {activeSubTab === 'dfa' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
          {/* Controls & Presets */}
          <div className="lg:col-span-1 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
            <h3 className="text-sm font-semibold text-white">Event Stream Input Tape</h3>

            <form onSubmit={handleFormSubmit} className="space-y-2.5">
              <div>
                <label className="block text-slate-400 text-xs font-mono mb-1.5">
                  Alphabet Σ = {'{'} s, a, l, e, x {'}'}
                </label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={customSequence}
                    onChange={(e) => setCustomSequence(e.target.value)}
                    placeholder="e.g., s a l e x"
                    className="flex-1 h-9 bg-[#080C14] border border-[#243247] rounded-lg px-3 text-xs font-mono text-cyan-300 focus:outline-none focus:border-indigo-500"
                  />
                  <button
                    type="submit"
                    className="h-9 px-3.5 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-xs font-medium transition-colors shrink-0 whitespace-nowrap"
                  >
                    Run Tape
                  </button>
                </div>
              </div>

              {invalidSymbols.length > 0 && (
                <div className="p-2.5 rounded-lg bg-amber-950/40 border border-amber-800/60 text-[11px] text-amber-200 flex items-start gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    Unrecognized symbol(s): <span className="font-mono">{invalidSymbols.join(', ')}</span>. Valid symbols
                    are <span className="font-mono">s, a, l, e, x</span>.
                  </span>
                </div>
              )}
            </form>

            {/* Attack Sequence Presets */}
            <div className="space-y-2">
              <span className="text-xs font-medium text-slate-300 block">Preset Attack Scenarios</span>
              <div className="space-y-1.5">
                {presets.map((p, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => handleApplyPreset(p.seq)}
                    className="w-full text-left p-2.5 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#2A3B58] text-xs transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300 font-medium truncate">
                        {p.label} ({p.seq})
                      </span>
                      <span
                        className={`text-[10px] font-mono shrink-0 ${
                          p.expected === 'Accept' ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {p.expected}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{p.desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Step Playback Bar */}
            <div className="pt-3 border-t border-[#1C2636] space-y-2.5">
              <div className="flex items-center justify-between text-xs font-mono tabular-nums text-slate-400">
                <span>
                  Step {safeStep} / {Math.max(0, trace.length - 1)}
                </span>
                <span className="text-indigo-300">
                  Symbol: {currentTraceStep?.symbol || 'START'}
                </span>
              </div>
              <input
                type="range"
                min={0}
                max={Math.max(0, trace.length - 1)}
                value={safeStep}
                onChange={(e) => setPlaybackStep(Number(e.target.value))}
                aria-label="DFA tape step"
                className="w-full accent-indigo-500 cursor-pointer"
              />
              <div className="grid grid-cols-3 gap-1.5">
                <button
                  type="button"
                  onClick={() => setPlaybackStep((s) => Math.max(0, s - 1))}
                  disabled={safeStep === 0}
                  className="h-8 px-2 text-xs bg-[#080C14] hover:bg-[#121A29] border border-[#243247] rounded-md text-slate-300 disabled:opacity-40 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
                >
                  <SkipBack className="w-3 h-3" />
                  <span>Prev</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPlaybackStep(safeStep === trace.length - 1 ? 0 : trace.length - 1)}
                  className="h-8 px-2 text-xs bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] rounded-md text-indigo-300 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>{isAtFinalStep ? 'Start' : 'Final'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPlaybackStep((s) => Math.min(trace.length - 1, s + 1))}
                  disabled={isAtFinalStep}
                  className="h-8 px-2 text-xs bg-indigo-600 hover:bg-indigo-500 rounded-md text-white disabled:opacity-40 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
                >
                  <span>Next</span>
                  <SkipForward className="w-3 h-3" />
                </button>
              </div>
            </div>
          </div>

          {/* DFA Visual States & Transition Table */}
          <div className="lg:col-span-2 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-5 min-w-0">
            {/* Accept / Reject Verdict Header */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <span className="text-xs font-mono text-slate-400">
                  {isAtFinalStep ? 'Final DFA Verdict' : `Step ${safeStep} Inspection`}
                </span>
                <div className="text-sm font-semibold text-white flex flex-wrap items-center gap-2 mt-1 font-mono tabular-nums">
                  {prevTraceStep ? (
                    <>
                      <span className="text-slate-400">{prevTraceStep.state.split('_')[0]}</span>
                      <span className="text-indigo-400 text-xs">
                        ──[{currentTraceStep?.symbol}]──▶
                      </span>
                      <span className="text-indigo-200 bg-indigo-950/60 px-2.5 py-0.5 rounded-md border border-indigo-700/60">
                        {currentTraceStep?.state}
                      </span>
                    </>
                  ) : (
                    <span className="text-indigo-200 bg-indigo-950/60 px-2.5 py-0.5 rounded-md border border-indigo-700/60">
                      Start: {currentTraceStep?.state}
                    </span>
                  )}
                </div>
              </div>

              {currentTraceStep?.accepted ? (
                <div className="flex items-center gap-1.5 text-xs text-emerald-200 font-semibold bg-emerald-950/60 border border-emerald-700/70 px-3 py-1.5 rounded-lg">
                  <ShieldAlert className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>ACCEPTED (q ∈ F) · Breach Confirmed</span>
                </div>
              ) : isAtFinalStep ? (
                <div className="flex items-center gap-1.5 text-xs text-rose-200 font-semibold bg-rose-950/60 border border-rose-700/70 px-3 py-1.5 rounded-lg">
                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                  <span>REJECTED (q ∉ F) · Pattern Not Matched</span>
                </div>
              ) : (
                <div className="flex items-center gap-1.5 text-xs text-sky-200 font-medium bg-sky-950/50 border border-sky-800/60 px-3 py-1.5 rounded-lg">
                  <CheckCircle2 className="w-4 h-4 text-sky-400 shrink-0" />
                  <span>Processing Intermediate Step</span>
                </div>
              )}
            </div>

            {/* Explicit Rejection Reason Banner */}
            {isAtFinalStep && !dfaData.is_accepted && rejectionReason && (
              <div className="p-3 rounded-lg bg-rose-950/35 border border-rose-800/60 text-xs text-rose-200 flex items-start gap-2.5">
                <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold text-rose-100">Rejection Reason</div>
                  <p className="text-[11px] font-mono text-rose-200/90 leading-relaxed">{rejectionReason}</p>
                </div>
              </div>
            )}

            {/* Interactive Clickable Tape Strip */}
            <div className="space-y-1.5">
              <span className="text-[11px] font-mono text-slate-400 block">
                Execution Tape Trace (click any step to inspect transition)
              </span>
              <div className="overflow-x-auto pb-1">
                <div className="inline-flex items-center gap-1.5 min-w-max">
                  {trace.map((step, idx) => {
                    const isActive = idx === safeStep;
                    const isPast = idx < safeStep;
                    return (
                      <React.Fragment key={idx}>
                        <button
                          type="button"
                          onClick={() => setPlaybackStep(idx)}
                          className={`px-2.5 py-1.5 rounded-lg border text-xs font-mono tabular-nums transition-colors text-left ${
                            isActive
                              ? 'bg-indigo-600 border-indigo-400 text-white font-semibold'
                              : step.accepted
                              ? 'bg-emerald-950/50 border-emerald-800/70 text-emerald-300 hover:bg-emerald-950/80'
                              : isPast
                              ? 'bg-[#121A29] border-[#243247] text-slate-300 hover:bg-[#192438]'
                              : 'bg-[#080C14] border-[#1C2636] text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          <div className="text-[10px] opacity-80">#{step.step} · {step.symbol}</div>
                          <div>{step.state.split('_')[0]}</div>
                        </button>
                        {idx < trace.length - 1 && (
                          <ArrowRight className="w-3 h-3 text-slate-600 shrink-0" />
                        )}
                      </React.Fragment>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* DFA States Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              {dfaData.formal_definition.Q.map((q) => {
                const isCurrent = currentTraceStep?.state === q;
                const isSource = transitionSourceState === q && !isCurrent;
                const isAccept = dfaData.formal_definition.F.includes(q);
                return (
                  <div
                    key={q}
                    className={`p-3.5 rounded-xl border transition-colors ${
                      isCurrent
                        ? isAccept
                          ? 'bg-emerald-950/50 border-emerald-500/80 ring-1 ring-emerald-400/50'
                          : 'bg-indigo-950/55 border-indigo-500/80 ring-1 ring-indigo-400/50'
                        : isSource
                        ? 'bg-[#121C2E] border-indigo-800/60 text-slate-200'
                        : isAccept
                        ? 'bg-[#080C14] border-emerald-900/60 text-slate-300'
                        : 'bg-[#080C14] border-[#1C2636] text-slate-400'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-mono tabular-nums font-semibold text-xs text-white">
                        {q.split('_')[0]}
                      </span>
                      {isAccept && (
                        <span className="text-[10px] text-emerald-300 font-mono">
                          Accept (F)
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-medium text-slate-200 mt-1 truncate" title={q}>
                      {q.split('_').slice(1).join(' ') || q}
                    </div>
                    <div className="mt-2 text-[11px] font-mono h-4">
                      {isCurrent ? (
                        <span className={isAccept ? 'text-emerald-300' : 'text-indigo-300'}>
                          Active Head
                        </span>
                      ) : isSource ? (
                        <span className="text-slate-400">Previous State</span>
                      ) : (
                        <span className="text-slate-600">Idle</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Transition Table δ(q, a) with active cell highlight */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                <span className="font-medium text-slate-300">Transition Function Table δ: Q × Σ → Q</span>
                {transitionSourceState && activeSymbol && VALID_ALPHABET.has(activeSymbol) && (
                  <span className="text-indigo-300 tabular-nums">
                    Active δ({transitionSourceState.split('_')[0]}, &apos;{activeSymbol}&apos;) ={' '}
                    {currentTraceStep?.state?.split('_')[0]}
                  </span>
                )}
              </div>
              <div className="overflow-x-auto rounded-xl border border-[#1C2636]">
                <table className="w-full text-xs font-mono tabular-nums border-collapse min-w-[540px]">
                  <thead>
                    <tr className="bg-[#080C14] text-slate-400 border-b border-[#1C2636]">
                      <th className="p-2.5 text-left font-medium sticky left-0 bg-[#080C14] z-10 border-r border-[#1C2636]">
                        State q ∈ Q
                      </th>
                      {[
                        { sym: 's', label: 's (Scan)' },
                        { sym: 'a', label: 'a (AuthFail)' },
                        { sym: 'l', label: 'l (Login)' },
                        { sym: 'e', label: 'e (Exploit)' },
                        { sym: 'x', label: 'x (Exfiltrate)' },
                      ].map((col) => (
                        <th
                          key={col.sym}
                          className={`p-2.5 text-center font-medium whitespace-nowrap ${
                            activeSymbol === col.sym ? 'text-indigo-300 bg-indigo-950/40' : ''
                          }`}
                        >
                          {col.label}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1C2636] bg-[#0D131F]">
                    {dfaData.formal_definition.Q.map((q) => {
                      const isCurrentStateRow = currentTraceStep?.state === q;
                      const isSourceRow = transitionSourceState === q;
                      const rowTrans = dfaData.transitions[q] || {};
                      return (
                        <tr
                          key={q}
                          className={`transition-colors ${
                            isCurrentStateRow
                              ? 'bg-indigo-950/35 text-white'
                              : isSourceRow
                              ? 'bg-[#121C2E] text-slate-200'
                              : 'text-slate-300 hover:bg-[#121A29]'
                          }`}
                        >
                          <td className="p-2.5 font-medium whitespace-nowrap sticky left-0 z-10 bg-inherit border-r border-[#1C2636]">
                            {isCurrentStateRow && <span className="text-indigo-400 mr-1.5">▶</span>}
                            {q}
                          </td>
                          {(['s', 'a', 'l', 'e', 'x'] as const).map((sym) => {
                            const isFiredCell = isSourceRow && activeSymbol === sym;
                            return (
                              <td
                                key={sym}
                                className={`p-2.5 text-center whitespace-nowrap ${
                                  isFiredCell
                                    ? 'bg-indigo-600 text-white font-semibold ring-1 ring-inset ring-indigo-300'
                                    : 'text-slate-400'
                                }`}
                              >
                                {rowTrans[sym]?.split('_')[0] || '—'}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Subtab 2: NFA to DFA Subset Construction Table */}
      {activeSubTab === 'subset_construction' && (
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-5">
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-xs text-sky-400 font-mono">
              <GitMerge className="w-3.5 h-3.5" />
              <span>Classical Algorithm · Powerset / Subset Construction</span>
            </div>
            <h3 className="text-base font-semibold text-white">
              Converting Nondeterministic NFA to Deterministic DFA
            </h3>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Subset construction determinizes parallel attack branches into DFA states{' '}
              <span className="font-mono text-cyan-300">Dᵢ ⊆ Q_NFA</span>. A composite DFA state is accepting if and
              only if it contains at least one NFA accepting state (
              <span className="font-mono text-emerald-300">Dᵢ ∩ F_NFA ≠ ∅</span>).
            </p>
          </div>

          {nfaToDfaData?.nfa && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 px-3.5 py-2.5 rounded-lg bg-[#080C14] border border-[#1C2636] text-xs font-mono tabular-nums text-slate-300">
              <span>Q_NFA = {'{'}{nfaToDfaData.nfa.states.join(', ')}{'}'}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>Σ = {'{'}{nfaToDfaData.nfa.alphabet.join(', ')}{'}'}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>q₀ = {nfaToDfaData.nfa.start_state}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-emerald-300">F_NFA = {'{'}{nfaToDfaData.nfa.accept_states.join(', ')}{'}'}</span>
            </div>
          )}

          {/* Subset Construction Table */}
          <div className="overflow-x-auto rounded-xl border border-[#1C2636]">
            <table className="w-full text-xs font-mono tabular-nums border-collapse min-w-[600px]">
              <thead>
                <tr className="bg-[#080C14] text-slate-400 border-b border-[#1C2636]">
                  <th className="p-3 text-left font-medium sticky left-0 bg-[#080C14] z-10 border-r border-[#1C2636]">
                    DFA State
                  </th>
                  <th className="p-3 text-left font-medium">Subset of NFA States (S ⊆ Q_NFA)</th>
                  <th className="p-3 text-center font-medium">δ_DFA(S, &apos;scan&apos;)</th>
                  <th className="p-3 text-center font-medium">δ_DFA(S, &apos;exploit&apos;)</th>
                  <th className="p-3 text-center font-medium">Acceptance Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1C2636] bg-[#0D131F]">
                {subsetRows.map((row, idx) => (
                  <tr
                    key={row.dfa_state}
                    className={`transition-colors ${
                      row.is_accept ? 'bg-emerald-950/20 hover:bg-emerald-950/35' : 'hover:bg-[#121A29]'
                    }`}
                  >
                    <td className="p-3 font-semibold text-white whitespace-nowrap sticky left-0 z-10 bg-inherit border-r border-[#1C2636]">
                      {row.dfa_state}
                      {idx === 0 && <span className="ml-2 text-[10px] text-indigo-300 font-normal">start</span>}
                    </td>
                    <td className="p-3 text-cyan-300 whitespace-nowrap">
                      {'{'} {row.nfa_subset.join(', ')} {'}'}
                    </td>
                    <td className="p-3 text-center text-slate-200 whitespace-nowrap">
                      {row.transitions['scan'] || '—'}
                    </td>
                    <td className="p-3 text-center text-slate-200 whitespace-nowrap">
                      {row.transitions['exploit'] || '—'}
                    </td>
                    <td className="p-3 text-center whitespace-nowrap">
                      {row.is_accept ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Accepting (∈ F_DFA)</span>
                        </span>
                      ) : (
                        <span className="text-slate-500">Non-Accepting</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Subtab 3: Investigation Workflow FSM */}
      {activeSubTab === 'workflow' && (
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <div>
            <div className="flex items-center gap-2 text-xs text-sky-400 font-mono">
              <Cpu className="w-3.5 h-3.5" />
              <span>Forensic Standard Operating Procedure State Machine</span>
            </div>
            <h3 className="text-base font-semibold text-white mt-1">ISO/IEC 27037 Forensic Lifecycle FSM</h3>
          </div>
          <div className="space-y-2.5 pt-2">
            {workflowStates.map((st, idx) => (
              <div
                key={st.id}
                className="flex items-center gap-4 p-3.5 bg-[#080C14] rounded-xl border border-[#1C2636]"
              >
                <div className="w-10 h-10 rounded-lg bg-[#0D131F] border border-[#29364D] flex items-center justify-center font-mono tabular-nums font-semibold text-indigo-300 shrink-0 text-xs">
                  {st.id}
                </div>
                <div className="flex-1 min-w-0">
                  <h4 className="text-xs font-semibold text-white">{st.name}</h4>
                  <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{st.desc}</p>
                </div>
                {idx < workflowStates.length - 1 && (
                  <ArrowRight className="w-4 h-4 text-slate-600 shrink-0 hidden sm:block" />
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
