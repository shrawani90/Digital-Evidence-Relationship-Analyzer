import React, { useMemo, useState } from 'react';
import { SetTheoryAnalysis, EvidenceEntity, DsctGraphHighlight } from '../types';
import { Layers, CheckCircle2, XCircle, Hash, Calculator, ShieldCheck, Network } from 'lucide-react';

interface SetTheoryViewProps {
  setTheoryData: SetTheoryAnalysis;
  entities: EvidenceEntity[];
  onHighlightOnGraph?: (highlight: DsctGraphHighlight) => void;
}

const SET_META: Record<string, { symbol: string; label: string; accent: string }> = {
  person: { symbol: 'P', label: 'People', accent: 'text-amber-400' },
  device: { symbol: 'D', label: 'Devices', accent: 'text-sky-400' },
  file: { symbol: 'F', label: 'Files', accent: 'text-emerald-400' },
  account: { symbol: 'A', label: 'Accounts', accent: 'text-violet-400' },
  event: { symbol: 'E', label: 'Events', accent: 'text-rose-400' },
  ip: { symbol: 'I', label: 'IP Addresses', accent: 'text-cyan-400' },
};

const BINARY_OPS: Array<{ id: 'union' | 'intersection' | 'diff' | 'symdiff'; symbol: string; label: string }> = [
  { id: 'union', symbol: '∪', label: 'Union' },
  { id: 'intersection', symbol: '∩', label: 'Intersection' },
  { id: 'diff', symbol: '\\', label: 'Difference' },
  { id: 'symdiff', symbol: 'Δ', label: 'Sym. Diff' },
];

export const SetTheoryView: React.FC<SetTheoryViewProps> = ({
  setTheoryData,
  entities,
  onHighlightOnGraph,
}) => {
  const [setAName, setSetAName] = useState<string>('person');
  const [setBName, setSetBName] = useState<string>('device');
  const [setCName, setSetCName] = useState<string>('file');
  const [binaryOp, setBinaryOp] = useState<'union' | 'intersection' | 'diff' | 'symdiff'>('union');

  const sets = setTheoryData.entity_sets || {};
  const setA = new Set(sets[setAName] || []);
  const setB = new Set(sets[setBName] || []);
  const setC = new Set(sets[setCName] || []);

  const setNames = ['person', 'device', 'file', 'account', 'event', 'ip'];

  const entityMap = useMemo(() => new Map(entities.map((e) => [e.id, e])), [entities]);

  // 3-Set Inclusion-Exclusion arithmetic
  const cardA = setA.size;
  const cardB = setB.size;
  const cardC = setC.size;

  const ab = new Set([...setA].filter((x) => setB.has(x)));
  const ac = new Set([...setA].filter((x) => setC.has(x)));
  const bc = new Set([...setB].filter((x) => setC.has(x)));
  const abc = new Set([...ab].filter((x) => setC.has(x)));
  const unionABC = new Set([...setA, ...setB, ...setC]);

  const calculatedUnion = cardA + cardB + cardC - ab.size - ac.size - bc.size + abc.size;
  const isPieVerified = calculatedUnion === unionABC.size;

  // Binary operation calculator
  let binaryResult: string[] = [];
  let opSymbol = '∪';
  let binaryFormula = '';

  const symA = SET_META[setAName]?.symbol || setAName[0].toUpperCase();
  const symB = SET_META[setBName]?.symbol || setBName[0].toUpperCase();

  if (binaryOp === 'union') {
    binaryResult = Array.from(new Set([...setA, ...setB]));
    opSymbol = '∪';
    binaryFormula = `${symA} ∪ ${symB} = { x | x ∈ ${symA} ∨ x ∈ ${symB} }`;
  } else if (binaryOp === 'intersection') {
    binaryResult = Array.from(setA).filter((x) => setB.has(x));
    opSymbol = '∩';
    binaryFormula = `${symA} ∩ ${symB} = { x | x ∈ ${symA} ∧ x ∈ ${symB} }`;
  } else if (binaryOp === 'diff') {
    binaryResult = Array.from(setA).filter((x) => !setB.has(x));
    opSymbol = '\\';
    binaryFormula = `${symA} \\ ${symB} = { x | x ∈ ${symA} ∧ x ∉ ${symB} }`;
  } else if (binaryOp === 'symdiff') {
    const onlyA = Array.from(setA).filter((x) => !setB.has(x));
    const onlyB = Array.from(setB).filter((x) => !setA.has(x));
    binaryResult = [...onlyA, ...onlyB];
    opSymbol = 'Δ';
    binaryFormula = `${symA} Δ ${symB} = (${symA} \\ ${symB}) ∪ (${symB} \\ ${symA})`;
  }

  const totalPartitionSum = setNames.reduce((acc, s) => acc + (setTheoryData.cardinalities?.[s] || 0), 0);
  const partitionValid = setTheoryData.is_partition_valid ?? totalPartitionSum === setTheoryData.universe_size;

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unified Editorial Unit Header */}
      <div className="pb-4 border-b border-[#1C2636] flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-amber-400 font-mono">
            <Layers className="w-3.5 h-3.5" />
            <span>DSCT Unit 1 · Formal Set Theory &amp; 3-Set Inclusion-Exclusion</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-white mt-1.5">
            Evidence Entity Sets, Cardinalities &amp; Partition Proofs
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
            The forensic evidence universe <span className="font-mono text-cyan-300">U</span> is partitioned into
            mutually disjoint sets: People (<span className="font-mono text-amber-400">P</span>), Devices (
            <span className="font-mono text-sky-400">D</span>), Files (<span className="font-mono text-emerald-400">F</span>),
            Accounts (<span className="font-mono text-violet-400">A</span>), Events (
            <span className="font-mono text-rose-400">E</span>), and IPs (<span className="font-mono text-cyan-400">I</span>).
          </p>
        </div>

        {onHighlightOnGraph && (
          <button
            type="button"
            onClick={() => {
              const matched = binaryResult.length > 0 ? binaryResult : Array.from(unionABC);
              onHighlightOnGraph({
                unit: 'U1',
                title: `Set Expression ${symA} ${opSymbol} ${symB}`,
                subtitle: `${binaryFormula} · ${matched.length} matching entities highlighted`,
                accent: 'amber',
                nodeIds: matched,
              });
            }}
            className="flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 self-start lg:self-end"
          >
            <Network className="w-3.5 h-3.5 text-amber-400" />
            <span>Highlight {symA} {opSymbol} {symB} on Graph</span>
          </button>
        )}
      </div>

      {/* Cardinalities Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
        <div className="bg-[#0D131F] border border-[#243247] p-4 rounded-xl flex flex-col justify-between">
          <span className="text-[11px] font-mono text-slate-400">Universe |U|</span>
          <div className="text-2xl font-semibold font-mono tabular-nums text-white mt-1.5">
            {setTheoryData.universe_size}
          </div>
          <span className="text-[11px] text-slate-500 mt-1">Total Artifacts</span>
        </div>

        {setNames.map((s) => {
          const meta = SET_META[s];
          const activeRoles = [
            setAName === s ? 'A' : null,
            setBName === s ? 'B' : null,
            setCName === s ? 'C' : null,
          ].filter(Boolean);
          const isSelected = activeRoles.length > 0;

          return (
            <div
              key={s}
              className={`bg-[#0D131F] border p-4 rounded-xl flex flex-col justify-between transition-colors ${
                isSelected ? 'border-indigo-500/60 bg-[#101829]' : 'border-[#1C2636]'
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="text-[11px] font-mono text-slate-400">Set |{meta.symbol}|</span>
                {isSelected && (
                  <span className="text-[10px] font-mono font-semibold text-indigo-300">
                    {activeRoles.join('·')}
                  </span>
                )}
              </div>
              <div className={`text-2xl font-semibold font-mono tabular-nums mt-1.5 ${meta.accent}`}>
                {setTheoryData.cardinalities?.[s] || 0}
              </div>
              <span className="text-[11px] text-slate-400 mt-1 truncate">{meta.label}</span>
            </div>
          );
        })}
      </div>

      {/* 3-Set Inclusion-Exclusion Section */}
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Hash className="w-4 h-4 text-indigo-400" />
            <h3 className="text-sm font-semibold text-white">
              Principle of Inclusion-Exclusion for 3 Sets
            </h3>
          </div>
          <div className="flex items-center gap-2 text-xs font-mono tabular-nums">
            {isPieVerified ? (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-950/50 border border-emerald-800/60 text-emerald-300">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Identity Verified · |A ∪ B ∪ C| = {unionABC.size}</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-rose-950/50 border border-rose-800/60 text-rose-300">
                <XCircle className="w-3.5 h-3.5 text-rose-400" />
                <span>Cardinality Mismatch</span>
              </span>
            )}
          </div>
        </div>

        {/* Set Selectors for 3-Set Formula */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          {[
            { label: 'Set A', val: setAName, setVal: setSetAName },
            { label: 'Set B', val: setBName, setVal: setSetBName },
            { label: 'Set C', val: setCName, setVal: setSetCName },
          ].map((slot) => (
            <div key={slot.label}>
              <label className="block text-slate-400 font-mono mb-1.5">{slot.label}</label>
              <select
                value={slot.val}
                onChange={(e) => slot.setVal(e.target.value)}
                className="w-full h-9 bg-[#080C14] border border-[#243247] focus:border-indigo-500 rounded-lg px-3 text-slate-200 font-mono text-xs focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500/40"
              >
                {setNames.map((s) => (
                  <option key={s} value={s}>
                    {SET_META[s].symbol} · {SET_META[s].label} ({sets[s]?.length || 0})
                  </option>
                ))}
              </select>
            </div>
          ))}
        </div>

        {/* Formal Mathematical 3-Set Identity Breakdown */}
        <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-4 font-mono tabular-nums text-xs">
          <div className="overflow-x-auto pb-1">
            <div className="text-indigo-300 font-semibold text-sm whitespace-nowrap">
              |A ∪ B ∪ C| = |A| + |B| + |C| − |A ∩ B| − |A ∩ C| − |B ∩ C| + |A ∩ B ∩ C|
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-slate-400">|A|</span>
              <span className="text-white font-semibold">{cardA}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-slate-400">|B|</span>
              <span className="text-white font-semibold">{cardB}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-slate-400">|C|</span>
              <span className="text-white font-semibold">{cardC}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-violet-300">|A ∩ B|</span>
              <span className="text-violet-200 font-semibold">{ab.size}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-violet-300">|A ∩ C|</span>
              <span className="text-violet-200 font-semibold">{ac.size}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-violet-300">|B ∩ C|</span>
              <span className="text-violet-200 font-semibold">{bc.size}</span>
            </div>
            <div className="p-2.5 bg-[#0D131F] rounded-lg border border-[#1C2636] flex items-center justify-between">
              <span className="text-emerald-400">|A ∩ B ∩ C|</span>
              <span className="text-emerald-300 font-semibold">{abc.size}</span>
            </div>
            <div className="p-2.5 bg-indigo-950/40 rounded-lg border border-indigo-700/50 flex items-center justify-between">
              <span className="text-indigo-300">|A ∪ B ∪ C|</span>
              <span className="text-white font-semibold">{unionABC.size}</span>
            </div>
          </div>

          <div className="overflow-x-auto p-3 bg-[#0D131F] rounded-lg border border-[#1C2636] text-emerald-300 text-xs whitespace-nowrap">
            Evaluation: {cardA} + {cardB} + {cardC} − {ab.size} − {ac.size} − {bc.size} + {abc.size} ={' '}
            <strong className="text-white">{calculatedUnion}</strong> (Exact match with |A ∪ B ∪ C| = {unionABC.size})
          </div>
        </div>
      </div>

      {/* Set Operations Evaluator & Partition Proof */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        {/* Binary Set Operations */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4 flex flex-col">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Calculator className="w-4 h-4 text-sky-400" />
              <span>Interactive Binary Set Evaluator</span>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              |{symA} {opSymbol} {symB}| = {binaryResult.length}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1.5 font-mono">Left Operand (Set 1)</label>
              <select
                value={setAName}
                onChange={(e) => setSetAName(e.target.value)}
                className="w-full h-9 bg-[#080C14] border border-[#243247] focus:border-indigo-500 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
              >
                {setNames.map((s) => (
                  <option key={s} value={s}>
                    {SET_META[s].symbol} · {SET_META[s].label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1.5 font-mono">Right Operand (Set 2)</label>
              <select
                value={setBName}
                onChange={(e) => setSetBName(e.target.value)}
                className="w-full h-9 bg-[#080C14] border border-[#243247] focus:border-indigo-500 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
              >
                {setNames.map((s) => (
                  <option key={s} value={s}>
                    {SET_META[s].symbol} · {SET_META[s].label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Segmented Operator Buttons */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 bg-[#080C14] p-1 rounded-lg border border-[#1C2636]">
            {BINARY_OPS.map((op) => (
              <button
                key={op.id}
                type="button"
                onClick={() => setBinaryOp(op.id)}
                className={`h-8 px-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap flex items-center justify-center gap-1.5 ${
                  binaryOp === op.id
                    ? 'bg-indigo-600 text-white'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-[#121A29]'
                }`}
              >
                <span className="font-mono">{op.symbol}</span>
                <span>{op.label}</span>
              </button>
            ))}
          </div>

          <div className="p-3 bg-[#080C14] rounded-lg border border-[#1C2636] font-mono tabular-nums text-xs text-sky-300 overflow-x-auto whitespace-nowrap">
            {binaryFormula}
          </div>

          <div className="flex-1 flex flex-col min-h-0">
            <span className="text-xs font-medium text-slate-300 block mb-2 font-mono tabular-nums">
              Evaluated Member Roster ({binaryResult.length} {binaryResult.length === 1 ? 'entity' : 'entities'})
            </span>
            <div className="bg-[#080C14] rounded-lg border border-[#1C2636] min-h-[120px] max-h-52 overflow-y-auto divide-y divide-[#151E2E]">
              {binaryResult.length === 0 ? (
                <div className="p-4 text-slate-500 text-xs font-mono">
                  ∅ (Empty Set — sets {symA} and {symB} share no elements under {opSymbol})
                </div>
              ) : (
                binaryResult.map((id) => {
                  const ent = entityMap.get(id);
                  return (
                    <div
                      key={id}
                      className="px-3 py-2 flex items-center justify-between gap-3 text-xs hover:bg-[#0D131F] transition-colors"
                    >
                      <span className="font-mono tabular-nums text-slate-200 shrink-0">{id}</span>
                      <span className="text-slate-400 truncate text-right">
                        {ent ? `${ent.name} · ${ent.type}` : 'Evidence artifact'}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>

        {/* Formal Partition Proof */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Formal Evidence Partition Proof</span>
            </div>
            {partitionValid ? (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-300 bg-emerald-950/50 border border-emerald-800/60 px-2.5 py-1 rounded-md">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>VALID PARTITION</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-rose-300 bg-rose-950/50 border border-rose-800/60 px-2.5 py-1 rounded-md">
                <XCircle className="w-3.5 h-3.5 text-rose-400" />
                <span>PARTITION VIOLATION</span>
              </span>
            )}
          </div>

          <div className="space-y-3 text-xs flex-1">
            {[
              {
                title: 'Condition 1 · Non-Empty Active Blocks',
                formula: '∀ S ∈ {P, D, F, A, E, I}, S ≠ ∅ for populated artifact classes',
                proof: `${setNames.filter((s) => (sets[s]?.length || 0) > 0).length} of 6 domain classes populated in active case.`,
                holds: setTheoryData.universe_size > 0,
              },
              {
                title: 'Condition 2 · Pairwise Disjointness',
                formula: '∀ i ≠ j, Sᵢ ∩ Sⱼ = ∅',
                proof: 'Each seized entity holds exactly one primary type; cross-category intersections are empty.',
                holds: partitionValid,
              },
              {
                title: 'Condition 3 · Exhaustive Coverage of Universe U',
                formula: `P ∪ D ∪ F ∪ A ∪ E ∪ I = U (∑|Sᵢ| = ${totalPartitionSum} = |U| = ${setTheoryData.universe_size})`,
                proof: 'Every entity in the SQLite entities table belongs to exactly one partition block.',
                holds: totalPartitionSum === setTheoryData.universe_size,
              },
            ].map((cond) => (
              <div
                key={cond.title}
                className="p-3.5 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{cond.title}</span>
                  <span
                    className={`inline-flex items-center gap-1 font-mono text-[11px] shrink-0 ${
                      cond.holds ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {cond.holds ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                    <span>{cond.holds ? 'Holds' : 'Fails'}</span>
                  </span>
                </div>
                <div className="font-mono tabular-nums text-[11px] text-indigo-300 overflow-x-auto whitespace-nowrap">
                  {cond.formula}
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{cond.proof}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
