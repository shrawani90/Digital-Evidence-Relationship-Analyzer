import React, { useState, useEffect, useCallback } from 'react';
import {
  Database,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Play,
  Zap,
  Layers,
  FileCode,
} from 'lucide-react';

import { SqlDbLiveContext } from '../types';

interface DatabaseSchemaViewProps {
  activeCaseId: string;
  dataVersion?: number;
  onDbContextChange?: (ctx: SqlDbLiveContext) => void;
}

export const DatabaseSchemaView: React.FC<DatabaseSchemaViewProps> = ({
  activeCaseId,
  dataVersion = 0,
  onDbContextChange,
}) => {
  const [comparisonResult, setComparisonResult] = useState<any>(null);
  const [comparisonError, setComparisonError] = useState<string | null>(null);
  const [indexBenchmark, setIndexBenchmark] = useState<any>(null);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);
  const [loadingCompare, setLoadingCompare] = useState<boolean>(false);

  const fetchComparison = useCallback(async () => {
    setLoadingCompare(true);
    setComparisonError(null);
    try {
      const res = await fetch(`/api/db/compare/${encodeURIComponent(activeCaseId)}`);
      const data = await res.json().catch(() => null);
      if (res.ok && data && data.status !== 'error') {
        setComparisonResult(data);
      } else {
        setComparisonResult(null);
        setComparisonError(
          data?.message ||
            data?.error ||
            `Case "${activeCaseId}" could not be verified in SQLite (HTTP ${res.status}).`
        );
      }
    } catch (err: any) {
      setComparisonResult(null);
      setComparisonError(err?.message || 'Unable to reach SQLite equivalence verifier.');
    } finally {
      setLoadingCompare(false);
    }
  }, [activeCaseId]);

  const fetchBenchmark = useCallback(async () => {
    setBenchmarkError(null);
    try {
      const res = await fetch('/api/db/benchmark');
      const data = await res.json().catch(() => null);
      if (res.ok && data && data.status !== 'error') {
        setIndexBenchmark(data);
      } else {
        setBenchmarkError(data?.message || data?.error || 'Unable to run SQLite index benchmark.');
      }
    } catch (err: any) {
      setBenchmarkError(err?.message || 'Unable to reach SQLite benchmark endpoint.');
    }
  }, []);

  useEffect(() => {
    void fetchComparison();
    void fetchBenchmark();
  }, [fetchComparison, fetchBenchmark, dataVersion]);

  useEffect(() => {
    onDbContextChange?.({
      comparison: comparisonResult,
      benchmark: indexBenchmark,
    });
  }, [comparisonResult, indexBenchmark, onDbContextChange]);

  const isExactMatch = Boolean(comparisonResult?.mathematical_equivalence);

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unit Header */}
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-1.5">
        <div className="flex items-center gap-2 text-xs text-sky-400 font-medium">
          <Database className="w-3.5 h-3.5" />
          <span>Relational Database as Mathematical n-ary Relations</span>
        </div>
        <h2 className="text-lg font-semibold tracking-tight text-white">
          SQLite Forensics Storage, Relational Algebra &amp; SQL Recursive CTE
        </h2>
        <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
          In Codd&apos;s relational model, a database table is an <strong className="text-slate-200 font-medium">n-ary mathematical relation</strong>,
          defined as a subset of a Cartesian product:{' '}
          <span className="font-mono text-cyan-300">
            Edges ⊆ Entities × Predicates × Entities × Time × Weight × Provenance
          </span>.
          SQLite provides zero-setup, single-file ACID persistence (WAL mode) with B-Tree indexing and recursive fixed-point query capabilities.
        </p>
      </div>

      {/* Dual Transitive Closure Verifier: SQL WITH RECURSIVE vs. Python Warshall */}
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              <h3 className="text-sm font-semibold text-white">
                Dual Transitive Closure Equivalence Verifier
              </h3>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Formally compares Relational Fixed-Point Semantics (SQL <code className="font-mono text-slate-300">WITH RECURSIVE</code>) against Boolean Matrix Multiplication (Python Roy-Warshall).
            </p>
          </div>

          <button
            onClick={() => {
              void fetchComparison();
              void fetchBenchmark();
            }}
            disabled={loadingCompare}
            className="flex items-center gap-1.5 h-8 px-3.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white transition-colors"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{loadingCompare ? 'Evaluating...' : 'Re-verify Equivalence'}</span>
          </button>
        </div>

        {comparisonError && (
          <div className="p-3.5 bg-amber-950/35 border border-amber-700/60 rounded-lg flex items-center gap-2.5 text-xs text-amber-200">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>{comparisonError}</span>
          </div>
        )}

        {comparisonResult && (
          <div className="space-y-4">
            {/* Equivalence Proof Banner */}
            <div
              className={`p-3.5 rounded-lg flex items-center justify-between gap-4 text-xs font-mono border ${
                isExactMatch
                  ? 'bg-[#0A1815] border-emerald-800/60 text-emerald-300'
                  : 'bg-rose-950/40 border-rose-800/60 text-rose-200'
              }`}
            >
              <span className="font-medium flex items-center gap-2">
                {isExactMatch ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
                )}
                <span>{comparisonResult.equivalence_proof}</span>
              </span>
              <span
                className={`text-[11px] hidden sm:inline whitespace-nowrap tabular-nums ${
                  isExactMatch ? 'text-emerald-400/80' : 'text-rose-300'
                }`}
              >
                {isExactMatch ? '100% Exact Match' : 'Mismatch Detected'}
              </span>
            </div>

            {/* Side by Side Comparison Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              {/* Method A: SQL Recursive CTE */}
              <div className="p-4 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sky-400">Method A: SQL Recursive Query (WITH RECURSIVE)</span>
                  <span className="font-mono tabular-nums text-slate-300 text-[11px]">
                    {comparisonResult.sql_recursive?.time_ms ?? 0} ms
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Evaluates Datalog fixed-point iteration with delimiter-safe cycle guards (<code className="font-mono text-slate-300">INSTR</code>) and excludes 1-hop direct pairs via <code className="font-mono text-slate-300">HAVING MIN(hops) &gt;= 2</code>.
                </p>
                <div className="p-3 bg-[#0D131F] rounded-lg border border-[#1C2636] font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed">
                  <code>
                    WITH RECURSIVE tc(src, dst, hops, path, visited) AS (<br />
                    &nbsp;&nbsp;SELECT src, dst, 1, src || &apos; -&gt; &apos; || dst, &apos;|&apos; || src || &apos;|&apos; || dst || &apos;|&apos; FROM edges<br />
                    &nbsp;&nbsp;UNION<br />
                    &nbsp;&nbsp;SELECT tc.src, e.dst, tc.hops + 1, tc.path || &apos; -&gt; &apos; || e.dst, tc.visited || e.dst || &apos;|&apos;<br />
                    &nbsp;&nbsp;FROM tc JOIN edges e ON tc.dst = e.src<br />
                    &nbsp;&nbsp;WHERE tc.hops &lt; ? AND INSTR(tc.visited, &apos;|&apos; || e.dst || &apos;|&apos;) = 0<br />
                    ) SELECT src, dst, MIN(hops) FROM tc WHERE src != dst GROUP BY src, dst HAVING MIN(hops) &gt;= 2
                  </code>
                </div>
                <div className="font-mono tabular-nums text-emerald-400 text-[11px]">
                  Discovered Indirect Connections: {comparisonResult.sql_recursive?.discovered_pairs_count ?? 0} pairs
                </div>
              </div>

              {/* Method B: Python Roy-Warshall */}
              <div className="p-4 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-violet-400">Method B: Python Roy-Warshall Matrix Closure</span>
                  <span className="font-mono tabular-nums text-slate-300 text-[11px]">
                    {comparisonResult.python_warshall?.time_ms ?? 0} ms
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Evaluates Boolean matrix powers: iterates through every vertex pivot k in 1..n with dynamic programming update: Wₖ[i, j] = Wₖ₋₁[i, j] ∨ (Wₖ₋₁[i, k] ∧ Wₖ₋₁[k, j]).
                </p>
                <div className="p-3 bg-[#0D131F] rounded-lg border border-[#1C2636] font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed">
                  <code>
                    for k in range(n):<br />
                    &nbsp;&nbsp;for i in range(n):<br />
                    &nbsp;&nbsp;&nbsp;&nbsp;for j in range(n):<br />
                    &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;W[i][j] = W[i][j] or (W[i][k] and W[k][j])
                  </code>
                </div>
                <div className="font-mono tabular-nums text-emerald-400 text-[11px]">
                  Discovered Indirect Connections: {comparisonResult.python_warshall?.discovered_pairs_count ?? 0} pairs
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Index Performance Benchmark & Provenance */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Index Benchmark */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Layers className="w-4 h-4 text-emerald-400" />
            <span>SQLite B-Tree Index Speed Benchmark</span>
          </div>

          <div className="space-y-3 text-xs">
            <p className="text-slate-400 leading-relaxed">
              Indexes on <span className="font-mono text-cyan-300">(case_id, src)</span> and{' '}
              <span className="font-mono text-cyan-300">(case_id, dst)</span> allow logarithmic adjacency queries during recursive multi-hop pathfinding.
            </p>

            {benchmarkError ? (
              <div className="p-3 bg-amber-950/35 border border-amber-700/60 rounded-lg text-amber-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>{benchmarkError}</span>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 font-mono tabular-nums">
                  <div className="p-3.5 bg-[#080C14] rounded-lg border border-[#1C2636]">
                    <span className="text-slate-400 text-[11px] font-sans">With B-Tree Index</span>
                    <div className="text-xl font-semibold text-emerald-400 mt-1">
                      {indexBenchmark ? `${indexBenchmark.indexed_lookup_us} μs` : '—'}
                    </div>
                    <span className="text-[10px] text-slate-500">O(log N) B-Tree Seek</span>
                  </div>

                  <div className="p-3.5 bg-[#080C14] rounded-lg border border-[#1C2636]">
                    <span className="text-slate-400 text-[11px] font-sans">Unindexed Table Scan</span>
                    <div className="text-xl font-semibold text-rose-400 mt-1">
                      {indexBenchmark ? `${indexBenchmark.unindexed_scan_us} μs` : '—'}
                    </div>
                    <span className="text-[10px] text-slate-500">O(N) Full Relation Scan</span>
                  </div>
                </div>

                <div className="p-3 bg-[#080C14] rounded-lg border border-[#1C2636] font-mono tabular-nums text-[11px] text-emerald-300">
                  {indexBenchmark?.speedup_factor || 'Running live SQLite B-Tree benchmark...'}
                </div>
              </>
            )}
          </div>
        </div>

        {/* Forensic Provenance & Integrity */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="w-4 h-4 text-indigo-400" />
            <span>Chain of Custody &amp; Evidence Provenance Schema</span>
          </div>

          <div className="space-y-3 text-xs">
            <p className="text-slate-400 leading-relaxed">
              In legal cyber investigations, every relation tuple must maintain unbroken provenance back to its seized log or disk artifact:
            </p>

            <div className="space-y-2 font-mono text-[11px]">
              <div className="p-3 bg-[#080C14] rounded-lg border border-[#1C2636] flex justify-between gap-3">
                <span className="text-slate-400">source_file</span>
                <span className="text-slate-200">disk_image_mft.csv, syslog_auth.log</span>
              </div>
              <div className="p-3 bg-[#080C14] rounded-lg border border-[#1C2636] flex justify-between gap-3">
                <span className="text-slate-400">added_at</span>
                <span className="text-slate-200">ISO-8601 Forensic Acquisition Timestamp</span>
              </div>
              <div className="p-3 bg-[#080C14] rounded-lg border border-[#1C2636] flex justify-between gap-3">
                <span className="text-slate-400">UNIQUE Constraint</span>
                <span className="text-cyan-400">UNIQUE(case_id, src, rel, dst, t)</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Relational Schema SQL Definition */}
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <FileCode className="w-4 h-4 text-sky-400" />
          <span>SQLite Mathematical Relations DDL (Zero-Setup ACID WAL Architecture)</span>
        </div>

        <pre className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] font-mono text-xs text-slate-300 overflow-x-auto leading-relaxed">
{`-- 1. Cases Table: Formal investigation domain
CREATE TABLE cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    incident_type TEXT NOT NULL,
    sample_logs TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

-- 2. Entities Table: Set of Seized Items (Subset of Universe U)
CREATE TABLE entities (
    id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('person', 'device', 'file', 'account', 'event', 'ip')),
    description TEXT,
    metadata TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (case_id, id),
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

-- 3. Edges Table: Mathematical n-ary Relation R ⊆ (Entities × Predicates × Entities × Time × Weight × Provenance)
CREATE TABLE edges (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    src TEXT NOT NULL,
    rel TEXT NOT NULL CHECK(LENGTH(TRIM(rel)) >= 1 AND LENGTH(TRIM(rel)) <= 64 AND rel NOT GLOB '*[^a-zA-Z0-9_-]*'),
    dst TEXT NOT NULL,
    t TEXT,
    w REAL DEFAULT 1.0 CHECK(w IS NULL OR (w >= 0.0 AND w <= 1.0)),
    source_file TEXT DEFAULT 'evidence_manifest.log',
    added_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (case_id, src) REFERENCES entities(case_id, id) ON DELETE CASCADE,
    FOREIGN KEY (case_id, dst) REFERENCES entities(case_id, id) ON DELETE CASCADE,
    UNIQUE(case_id, src, rel, dst, t)
);

-- 4. B-Tree Indexes for logarithmic adjacency & audit queries
CREATE INDEX idx_edges_case_src ON edges(case_id, src);
CREATE INDEX idx_edges_case_dst ON edges(case_id, dst);
CREATE INDEX idx_audit_case ON audit_logs(case_id, timestamp DESC);`}
        </pre>
      </div>
    </div>
  );
};
