import React, { useState, useEffect } from 'react';
import { PDAAnalysis, EvidenceEntity, DsctGraphHighlight } from '../types';
import {
  Layers,
  CheckCircle2,
  XCircle,
  AlertOctagon,
  RotateCcw,
  SkipBack,
  SkipForward,
  Network,
} from 'lucide-react';

interface PdaViewProps {
  pdaData: PDAAnalysis;
  entities?: EvidenceEntity[];
  onRunPda: (inputStr: string) => void;
  onHighlightOnGraph?: (highlight: DsctGraphHighlight) => void;
}

export const PdaView: React.FC<PdaViewProps> = ({
  pdaData,
  entities = [],
  onRunPda,
  onHighlightOnGraph,
}) => {
  const [customInput, setCustomInput] = useState<string>(pdaData.input_string);
  const [activeStepIdx, setActiveStepIdx] = useState<number>(Math.max(0, pdaData.trace.length - 1));

  const trace = pdaData.trace || [];

  // Keep input and active step synced to latest server evaluation
  useEffect(() => {
    setCustomInput(pdaData.input_string);
    setActiveStepIdx(Math.max(0, (pdaData.trace || []).length - 1));
  }, [pdaData]);

  const safeStepIdx = Math.min(activeStepIdx, Math.max(0, trace.length - 1));
  const currentStep = trace[safeStepIdx] || trace[trace.length - 1];
  const isAtFinalStep = safeStepIdx >= Math.max(0, trace.length - 1);

  const presets = [
    {
      label: 'Triple Nested Archive',
      str: '{ [ ( payload.kdbx ) ] }',
      expected: 'Accept',
    },
    {
      label: 'Sandbox Execution Scope',
      str: '{ [ sudo ] }',
      expected: 'Accept',
    },
    {
      label: 'Mismatched Exploit Boundary',
      str: '{ [ error } ]',
      expected: 'Reject',
    },
    {
      label: 'Unclosed Archive Header',
      str: '{ [ { truncated',
      expected: 'Reject',
    },
  ];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onRunPda(customInput);
  };

  const handleApplyPreset = (val: string) => {
    setCustomInput(val);
    onRunPda(val);
  };

  const classifyAction = (action: string, state: string) => {
    if (state === 'q_REJECT' || action.includes('ERROR')) return 'reject';
    if (state === 'q_ACCEPT' || action.includes('ACCEPT')) return 'accept';
    if (action.startsWith('PUSH')) return 'push';
    if (action.startsWith('POP')) return 'pop';
    return 'init';
  };

  const currentOp = classifyAction(currentStep?.action || '', currentStep?.state || '');

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unit Header */}
      <div className="pb-4 border-b border-[#1C2636] flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-sky-400 font-mono">
            <Layers className="w-3.5 h-3.5" />
            <span>DSCT Unit 6 · Pushdown Automata (PDA) &amp; Memory Stacks</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-white mt-1.5">
            Nested Evidence Extraction &amp; Stack Memory Verification
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
            Pushdown Automata augment finite state machines with an unbounded LIFO stack{' '}
            <span className="font-mono text-cyan-300">Γ</span>, recognizing Type-2 context-free languages. In
            forensics, PDAs verify recursive archive containers and nested payload delimiters before extraction.
          </p>
        </div>

        {onHighlightOnGraph && (
          <button
            type="button"
            onClick={() => {
              const innerTokens = pdaData.input_string
                .replace(/[{}\[\]()]/g, ' ')
                .split(/\s+/)
                .map((t) => t.trim().toLowerCase())
                .filter((t) => t.length >= 3);
              const matched = entities
                .filter((ent) => {
                  const hay = [ent.id, ent.name, ent.description || ''].join(' ').toLowerCase();
                  return innerTokens.some((tok) => hay.includes(tok));
                })
                .map((e) => e.id);
              const fallback = entities
                .filter((e) => e.type === 'file' || e.type === 'device' || e.type === 'event')
                .map((e) => e.id);
              const finalIds = matched.length > 0 ? matched : fallback;

              onHighlightOnGraph({
                unit: 'U6',
                title: `PDA Stack Step ${safeStepIdx} · ${pdaData.is_accepted ? 'BALANCED (ACCEPT)' : 'MALFORMED (REJECT)'}`,
                subtitle: `Top stack: [${(currentStep?.stack_snapshot || ['Z0']).join(' ')}] · Action: ${currentStep?.action || 'INIT'}`,
                accent: 'sky',
                nodeIds: finalIds.length > 0 ? finalIds : entities.map((e) => e.id),
              });
            }}
            className="flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/40 text-sky-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 self-start lg:self-end"
          >
            <Network className="w-3.5 h-3.5 text-sky-400" />
            <span>Highlight Stack Targets on Graph</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        {/* Controls & Input */}
        <div className="lg:col-span-1 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <h3 className="text-sm font-semibold text-white">PDA Input Stream</h3>

          <form onSubmit={handleSubmit} className="space-y-2.5">
            <label htmlFor="pda-input-field" className="block text-[11px] font-mono text-slate-400">
              Delimiters Σ = {'{'} {'{'}, {'}'}, [, ], (, ) {'}'}
            </label>
            <input
              id="pda-input-field"
              type="text"
              value={customInput}
              onChange={(e) => setCustomInput(e.target.value)}
              placeholder="e.g. { [ ( file ) ] }"
              className="w-full h-9 bg-[#080C14] border border-[#243247] focus:border-indigo-500 rounded-lg px-3 text-xs font-mono text-cyan-300 focus:outline-none"
            />
            <button
              type="submit"
              className="w-full h-9 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-xs font-medium transition-colors"
            >
              Execute PDA on Stack
            </button>
          </form>

          {/* Presets */}
          <div className="space-y-2">
            <span className="text-xs font-medium text-slate-300 block">Preset Nested Structures</span>
            <div className="space-y-1.5">
              {presets.map((p, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => handleApplyPreset(p.str)}
                  className="w-full text-left p-2.5 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#2A3B58] transition-colors space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-medium text-slate-200">{p.label}</span>
                    <span
                      className={`font-mono shrink-0 ${
                        p.expected === 'Accept' ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {p.expected}
                    </span>
                  </div>
                  <div className="text-xs font-mono text-cyan-300 truncate">{p.str}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Stepper controls */}
          <div className="pt-3 border-t border-[#1C2636] space-y-2.5">
            <div className="flex items-center justify-between text-xs font-mono tabular-nums text-slate-400">
              <span>
                Step {safeStepIdx} / {Math.max(0, trace.length - 1)}
              </span>
              <span className="text-sky-300">
                Input: &apos;{currentStep?.input_char || 'START'}&apos;
              </span>
            </div>
            <input
              type="range"
              min={0}
              max={Math.max(0, trace.length - 1)}
              value={safeStepIdx}
              onChange={(e) => setActiveStepIdx(Number(e.target.value))}
              aria-label="PDA stack execution step"
              className="w-full accent-indigo-500 cursor-pointer"
            />
            <div className="grid grid-cols-3 gap-1.5">
              <button
                type="button"
                onClick={() => setActiveStepIdx((i) => Math.max(0, i - 1))}
                disabled={safeStepIdx === 0}
                className="h-8 px-2 text-xs bg-[#080C14] hover:bg-[#121A29] border border-[#243247] rounded-md text-slate-300 disabled:opacity-40 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
              >
                <SkipBack className="w-3 h-3" />
                <span>Back</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveStepIdx(isAtFinalStep ? 0 : Math.max(0, trace.length - 1))}
                className="h-8 px-2 text-xs bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] rounded-md text-indigo-300 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
              >
                <RotateCcw className="w-3 h-3" />
                <span>{isAtFinalStep ? 'Start' : 'Final'}</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveStepIdx((i) => Math.min(trace.length - 1, i + 1))}
                disabled={isAtFinalStep}
                className="h-8 px-2 text-xs bg-indigo-600 hover:bg-indigo-500 rounded-md text-white disabled:opacity-40 transition-colors flex items-center justify-center gap-1 whitespace-nowrap"
              >
                <span>Next</span>
                <SkipForward className="w-3 h-3" />
              </button>
            </div>
          </div>
        </div>

        {/* Stack Memory Visualizer */}
        <div className="lg:col-span-2 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-5 min-w-0">
          {/* Status & Accept/Reject Header */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="text-xs font-mono text-slate-400">
                PDA State: <strong className="text-slate-200">{currentStep?.state || 'q0_Processing'}</strong>
              </span>
              <h3 className="text-base font-semibold text-white mt-0.5 font-mono tabular-nums">
                Stack Depth: {Math.max(0, (currentStep?.stack_snapshot?.length ?? 1) - 1)} open delimiter(s) ·{' '}
                {currentStep?.stack_snapshot?.length ?? 1} frame(s)
              </h3>
            </div>

            {pdaData.is_accepted ? (
              <div className="flex items-center gap-1.5 text-xs text-emerald-200 font-semibold bg-emerald-950/60 border border-emerald-700/70 px-3 py-1.5 rounded-lg">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>ACCEPTED · Balanced Nested Structure</span>
              </div>
            ) : (
              <div className="flex items-center gap-1.5 text-xs text-rose-200 font-semibold bg-rose-950/60 border border-rose-700/70 px-3 py-1.5 rounded-lg">
                <AlertOctagon className="w-4 h-4 text-rose-400 shrink-0" />
                <span>REJECTED · Stack Boundary Violation</span>
              </div>
            )}
          </div>

          {/* Explicit Rejection / Failure Diagnostic Banner */}
          {!pdaData.is_accepted && (
            <div className="p-3.5 rounded-lg bg-rose-950/40 border border-rose-800/70 text-xs text-rose-200 flex items-start gap-2.5">
              <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div className="font-semibold text-rose-100">Rejection Diagnostic</div>
                <p className="font-mono text-[11px] text-rose-200/90 leading-relaxed break-words">
                  {pdaData.error_message ||
                    `Input did not return stack to bottom marker Z0 (final stack: [${(pdaData.final_stack || []).join(', ')}]).`}
                </p>
              </div>
            </div>
          )}

          {/* Active Transition Operation Callout */}
          <div
            className={`p-3 rounded-lg border font-mono text-xs flex flex-wrap items-center justify-between gap-2 ${
              currentOp === 'reject'
                ? 'bg-rose-950/40 border-rose-800/70 text-rose-200'
                : currentOp === 'accept'
                ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-200'
                : currentOp === 'push'
                ? 'bg-indigo-950/45 border-indigo-700/60 text-indigo-200'
                : currentOp === 'pop'
                ? 'bg-sky-950/45 border-sky-700/60 text-sky-200'
                : 'bg-[#080C14] border-[#1C2636] text-slate-300'
            }`}
          >
            <span>{currentStep?.action}</span>
            <span className="text-[10px] uppercase tracking-wider font-semibold opacity-90">
              {currentOp === 'push'
                ? 'PUSH ↑'
                : currentOp === 'pop'
                ? 'POP ↓'
                : currentOp === 'reject'
                ? 'HALT · REJECT'
                : currentOp === 'accept'
                ? 'HALT · ACCEPT'
                : 'INIT'}
            </span>
          </div>

          {/* Vertical Stack Tower + Tabular Trace Table */}
          <div className="grid grid-cols-1 xl:grid-cols-5 gap-5 items-start">
            {/* Visual LIFO Stack Tower */}
            <div className="xl:col-span-2 flex flex-col items-center bg-[#080C14] border border-[#1C2636] rounded-xl p-4">
              <span className="text-[11px] font-mono text-slate-400 mb-3">▲ Top of Stack (LIFO)</span>

              <div className="w-full max-w-[216px] bg-[#0D131F] border-x-2 border-b-2 border-[#2B3B56] rounded-b-xl p-3 flex flex-col-reverse items-center gap-2 min-h-[220px] justify-start">
                {(currentStep?.stack_snapshot || ['Z0']).map((symbol, idx) => {
                  const isBottom = symbol === 'Z0';
                  const isTop = idx === (currentStep?.stack_snapshot.length || 1) - 1;
                  const isRejectedTop = isTop && !isBottom && currentOp === 'reject';

                  return (
                    <div
                      key={`${symbol}-${idx}`}
                      className={`w-full py-2 px-3 rounded-lg text-center font-mono tabular-nums font-semibold text-xs transition-all border ${
                        isBottom
                          ? 'bg-[#121A29] text-slate-400 border-[#29364D]'
                          : isRejectedTop
                          ? 'bg-rose-600 text-white border-rose-300'
                          : isTop
                          ? 'bg-indigo-600 text-white border-indigo-400/80'
                          : 'bg-sky-950/70 text-sky-200 border-sky-800/70'
                      }`}
                    >
                      <span>{symbol}</span>{' '}
                      {isBottom && <span className="text-[10px] text-slate-500 font-normal">(Bottom)</span>}
                      {isTop && !isBottom && (
                        <span className="text-[10px] opacity-90 font-normal">
                          {isRejectedTop ? '(Mismatch)' : '(Top)'}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>

              <span className="text-[11px] font-mono text-slate-500 mt-3 text-center">
                Stack Alphabet Γ = {'{'} Z₀, {'{'}, [, ( {'}'}
              </span>
            </div>

            {/* Tabular Execution Trace Log */}
            <div className="xl:col-span-3 bg-[#080C14] rounded-xl border border-[#1C2636] overflow-hidden min-w-0">
              <div className="px-4 py-2.5 bg-[#0D131F] border-b border-[#1C2636] flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">Stack Execution Trace</span>
                <span className="text-[11px] font-mono tabular-nums text-slate-400">
                  {trace.length} transition{trace.length === 1 ? '' : 's'}
                </span>
              </div>
              <div className="overflow-auto max-h-[290px]">
                <table className="w-full text-[11px] font-mono tabular-nums border-collapse min-w-[400px]">
                  <thead className="sticky top-0 bg-[#080C14] z-10 border-b border-[#1C2636] text-slate-400">
                    <tr>
                      <th className="p-2 text-left font-medium">Step</th>
                      <th className="p-2 text-center font-medium">Char</th>
                      <th className="p-2 text-left font-medium">Operation</th>
                      <th className="p-2 text-right font-medium">Stack Γ</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#151E2E]">
                    {trace.map((t, idx) => {
                      const op = classifyAction(t.action, t.state);
                      const isActive = idx === safeStepIdx;
                      return (
                        <tr
                          key={idx}
                          onClick={() => setActiveStepIdx(idx)}
                          className={`cursor-pointer transition-colors ${
                            isActive
                              ? op === 'reject'
                                ? 'bg-rose-950/60 text-rose-100'
                                : 'bg-[#1A263D] text-white'
                              : op === 'reject'
                              ? 'bg-rose-950/25 text-rose-300 hover:bg-rose-950/45'
                              : op === 'accept'
                              ? 'bg-emerald-950/20 text-emerald-300 hover:bg-emerald-950/35'
                              : 'text-slate-300 hover:bg-[#101829]'
                          }`}
                        >
                          <td className="p-2 whitespace-nowrap font-semibold">#{t.step}</td>
                          <td className="p-2 text-center whitespace-nowrap text-cyan-300">
                            {t.input_char}
                          </td>
                          <td className="p-2 whitespace-nowrap">
                            {op === 'push' ? (
                              <span className="text-indigo-300">PUSH</span>
                            ) : op === 'pop' ? (
                              <span className="text-sky-300">POP</span>
                            ) : op === 'reject' ? (
                              <span className="text-rose-300 font-semibold">REJECT</span>
                            ) : op === 'accept' ? (
                              <span className="text-emerald-300 font-semibold">ACCEPT</span>
                            ) : (
                              <span className="text-slate-400">INIT</span>
                            )}
                          </td>
                          <td className="p-2 text-right whitespace-nowrap text-slate-400">
                            [{t.stack_snapshot.join(', ')}]
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
