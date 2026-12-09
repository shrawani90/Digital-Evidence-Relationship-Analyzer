import React, { useState, useEffect, useMemo } from 'react';
import { AuditLogEntry, User } from '../types';
import { fetchAuditLogs } from '../services/authService';
import {
  RotateCcw,
  History,
  Clock,
  Search,
  Download,
  ShieldAlert,
  AlertTriangle,
  Mail,
  CheckCircle2,
  Database,
  Loader2,
  AlertCircle,
  X,
} from 'lucide-react';

interface AuditLogDrawerProps {
  isOpen: boolean;
  activeCaseId: string;
  currentUser?: User;
  onSeedDemoData?: () => Promise<{ ok: boolean; message?: string; error?: string }>;
  onClose: () => void;
}

type AuditCategory = 'all' | 'http_403' | 'http_429' | 'email' | 'exports' | 'cases' | 'auth';

interface StatusPresentation {
  label: string;
  classes: string;
  category: Exclude<AuditCategory, 'all'>;
}

function classifyAuditEntry(entry: AuditLogEntry): StatusPresentation {
  const act = (entry.action || '').toUpperCase();
  const details = (entry.details || '').toLowerCase();

  if (act.includes('403') || act.includes('ACCESS_DENIED')) {
    return {
      label: 'HTTP 403 · Blocked',
      classes: 'bg-rose-950/70 text-rose-300 border-rose-700/70',
      category: 'http_403',
    };
  }
  if (act.includes('429') || act.includes('RATE_LIMITED')) {
    return {
      label: 'HTTP 429 · Throttled',
      classes: 'bg-amber-950/70 text-amber-300 border-amber-700/70',
      category: 'http_429',
    };
  }
  if (act.includes('EXPORT')) {
    const isCsv = act.includes('CSV');
    return {
      label: isCsv ? 'Snapshot · CSV' : 'Snapshot · JSON',
      classes: isCsv
        ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/70'
        : 'bg-sky-950/70 text-sky-300 border-sky-700/70',
      category: 'exports',
    };
  }
  if (act.includes('EMAIL')) {
    const failed = act.includes('FAILED') || act.includes('EXPIRED') || details.includes('failed');
    const unconfigured = details.includes('unconfigured');
    return {
      label: failed ? 'Delivery Failed' : unconfigured ? 'Unconfigured' : 'Email Logged',
      classes: failed
        ? 'bg-rose-950/60 text-rose-300 border-rose-800/70'
        : unconfigured
        ? 'bg-amber-950/60 text-amber-300 border-amber-800/70'
        : 'bg-cyan-950/70 text-cyan-300 border-cyan-700/70',
      category: 'email',
    };
  }
  if (act.includes('CASE_DOCUMENT_SCANNED')) {
    const isFallback = details.includes('deterministic 429 fallback');
    return {
      label: isFallback ? 'HTTP 200 · Doc Fallback' : 'HTTP 200 · Doc Scanned',
      classes: isFallback
        ? 'bg-amber-950/70 text-amber-300 border-amber-700/70'
        : 'bg-cyan-950/70 text-cyan-300 border-cyan-700/70',
      category: 'cases',
    };
  }
  if (act.includes('DEMO_DATA_SEED')) {
    return {
      label: 'HTTP 200 · Demo Seeded',
      classes: 'bg-emerald-950/70 text-emerald-300 border-emerald-700/70',
      category: 'cases',
    };
  }
  if (
    act.includes('CASE') ||
    act.includes('ENTITY') ||
    act.includes('RELATION') ||
    act.includes('IMPORT')
  ) {
    return {
      label: 'HTTP 200 · Recorded',
      classes: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/70',
      category: 'cases',
    };
  }
  return {
    label: 'Verified Event',
    classes: 'bg-indigo-950/60 text-indigo-300 border-indigo-800/70',
    category: 'auth',
  };
}

export const AuditLogDrawer: React.FC<AuditLogDrawerProps> = ({
  isOpen,
  activeCaseId,
  currentUser,
  onSeedDemoData,
  onClose,
}) => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [filterMode, setFilterMode] = useState<'case' | 'all'>('all');
  const [category, setCategory] = useState<AuditCategory>('all');
  const [roleFilter, setRoleFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [isSeedingDemo, setIsSeedingDemo] = useState(false);
  const [seedNotice, setSeedNotice] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const canSeedDemo = currentUser?.role === 'admin' || currentUser?.role === 'investigator';

  const loadLogs = async () => {
    setLoading(true);
    try {
      const data = await fetchAuditLogs(filterMode === 'case' ? activeCaseId : undefined);
      setLogs(Array.isArray(data) ? data : []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      setSeedNotice(null);
      loadLogs();
    }
  }, [isOpen, filterMode, activeCaseId]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  const enrichedLogs = useMemo(
    () =>
      logs.map((entry) => ({
        entry,
        status: classifyAuditEntry(entry),
      })),
    [logs]
  );

  const counts = useMemo(() => {
    let denied403 = 0;
    let throttled429 = 0;
    let emailEvents = 0;
    let exportEvents = 0;
    for (const item of enrichedLogs) {
      if (item.status.category === 'http_403') denied403++;
      else if (item.status.category === 'http_429') throttled429++;
      else if (item.status.category === 'email') emailEvents++;
      else if (item.status.category === 'exports') exportEvents++;
    }
    return { total: enrichedLogs.length, denied403, throttled429, emailEvents, exportEvents };
  }, [enrichedLogs]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return enrichedLogs.filter(({ entry, status }) => {
      if (category !== 'all' && status.category !== category) return false;
      if (roleFilter !== 'all' && (entry.user_role || '').toLowerCase() !== roleFilter) return false;
      if (q) {
        const hay = [
          entry.action,
          entry.user_name,
          entry.user_role,
          entry.target_type,
          entry.target_id,
          entry.details || '',
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [enrichedLogs, category, roleFilter, searchQuery]);

  const handleExportLogs = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      scope: filterMode === 'case' ? activeCaseId : 'all',
      filters: { category, role: roleFilter, search: searchQuery || null },
      count: filteredLogs.length,
      entries: filteredLogs.map((x) => ({
        ...x.entry,
        status: x.status.label,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `forensic_audit_delivery_log_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!isOpen) return null;

  const categoryChips: Array<{ id: AuditCategory; label: string }> = [
    { id: 'all', label: `All (${counts.total})` },
    { id: 'http_403', label: `HTTP 403 (${counts.denied403})` },
    { id: 'http_429', label: `HTTP 429 (${counts.throttled429})` },
    { id: 'exports', label: `Exports (${counts.exportEvents})` },
    { id: 'email', label: `Delivery (${counts.emailEvents})` },
    { id: 'cases', label: 'Cases' },
    { id: 'auth', label: 'Auth & RBAC' },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-end bg-black/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="bg-[#0D131F] border-l border-[#1C2636] w-full max-w-2xl h-full shadow-2xl flex flex-col text-slate-100 overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-4 bg-[#080C14] border-b border-[#1C2636] flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="p-2 rounded-lg bg-indigo-950/70 border border-indigo-800/60 text-indigo-400 shrink-0">
              <History className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="font-semibold text-white text-sm sm:text-base truncate">
                Audit &amp; Delivery Log (SQLite)
              </h3>
              <p
                className="text-[11px] text-slate-400 truncate"
                title="Chain-of-custody actions, RBAC HTTP 403 blocks, HTTP 429 rate limits & email delivery trail"
              >
                Chain-of-custody actions, RBAC HTTP 403 blocks, HTTP 429 rate limits &amp; email delivery trail
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {onSeedDemoData && (
              <button
                type="button"
                disabled={isSeedingDemo}
                onClick={async () => {
                  setSeedNotice(null);
                  setIsSeedingDemo(true);
                  try {
                    const res = await onSeedDemoData();
                    if (!res.ok) {
                      setSeedNotice({
                        type: 'error',
                        message: res.error || 'Unable to restore demo data.',
                      });
                    } else {
                      setSeedNotice({
                        type: 'success',
                        message: res.message || 'Restored canonical demo cases and logged DEMO_DATA_SEEDED.',
                      });
                    }
                    await loadLogs();
                  } finally {
                    setIsSeedingDemo(false);
                  }
                }}
                className="flex items-center gap-1.5 h-8 px-2.5 bg-[#0D131F] hover:bg-[#141E30] disabled:opacity-50 text-slate-200 border border-[#1C2636] rounded-lg text-xs transition-colors whitespace-nowrap shrink-0"
                title={
                  canSeedDemo
                    ? 'Restore canonical demo forensic cases in SQLite without removing custom cases'
                    : 'Requires Investigator/Admin role (click to test server-enforced HTTP 403 and see ACCESS_DENIED_403 logged)'
                }
              >
                {isSeedingDemo ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />
                ) : (
                  <Database className="w-3.5 h-3.5 text-emerald-400" />
                )}
                <span className="hidden sm:inline">{isSeedingDemo ? 'Seeding' : 'Seed Demo'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleExportLogs}
              disabled={filteredLogs.length === 0}
              className="flex items-center gap-1.5 h-8 px-2.5 bg-[#0D131F] hover:bg-[#141E30] disabled:opacity-40 text-slate-200 border border-[#1C2636] rounded-lg text-xs transition-colors whitespace-nowrap shrink-0"
              title="Export filtered audit entries as JSON"
            >
              <Download className="w-3.5 h-3.5 text-slate-400" />
              <span className="hidden sm:inline">Export</span>
            </button>
            <button
              type="button"
              onClick={loadLogs}
              disabled={loading}
              className="flex items-center gap-1.5 h-8 px-2.5 bg-[#0D131F] hover:bg-[#141E30] text-slate-200 border border-[#1C2636] rounded-lg text-xs transition-colors whitespace-nowrap shrink-0"
              title="Refresh from SQLite"
            >
              <RotateCcw className={`w-3.5 h-3.5 text-slate-400 ${loading ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">{loading ? 'Syncing' : 'Refresh'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-white hover:bg-[#121A29] rounded-lg transition-colors shrink-0"
              title="Close Audit Log (Esc)"
              aria-label="Close Audit Log"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {seedNotice && (
          <div
            className={`px-5 py-2.5 border-b text-xs flex items-start justify-between gap-2 shrink-0 ${
              seedNotice.type === 'error'
                ? 'bg-rose-950/45 border-rose-800/70 text-rose-200'
                : 'bg-emerald-950/45 border-emerald-800/70 text-emerald-200'
            }`}
          >
            <div className="flex items-start gap-2">
              {seedNotice.type === 'error' ? (
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              )}
              <span className="leading-relaxed">{seedNotice.message}</span>
            </div>
            <button
              type="button"
              onClick={() => setSeedNotice(null)}
              className="text-slate-400 hover:text-white shrink-0"
              aria-label="Dismiss seed status"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Summary KPI Strip */}
        <div className="px-5 py-3 bg-[#0A0F19] border-b border-[#1C2636] grid grid-cols-2 sm:grid-cols-4 gap-2 shrink-0">
          <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
            <div className="text-[10px] font-mono uppercase text-slate-500">Total Logged</div>
            <div className="text-sm font-mono tabular-nums font-semibold text-white mt-0.5 flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-indigo-400" />
              <span>{counts.total}</span>
            </div>
          </div>
          <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
            <div className="text-[10px] font-mono uppercase text-slate-500">HTTP 403</div>
            <div className="text-sm font-mono tabular-nums font-semibold text-rose-300 mt-0.5 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              <span>{counts.denied403}</span>
            </div>
          </div>
          <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
            <div className="text-[10px] font-mono uppercase text-slate-500">HTTP 429</div>
            <div className="text-sm font-mono tabular-nums font-semibold text-amber-300 mt-0.5 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              <span>{counts.throttled429}</span>
            </div>
          </div>
          <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
            <div className="text-[10px] font-mono uppercase text-slate-500">Delivery</div>
            <div className="text-sm font-mono tabular-nums font-semibold text-cyan-300 mt-0.5 flex items-center gap-1.5">
              <Mail className="w-3.5 h-3.5 text-cyan-400" />
              <span>{counts.emailEvents}</span>
            </div>
          </div>
        </div>

        {/* Filter Controls */}
        <div className="px-5 py-3 border-b border-[#1C2636] space-y-2.5 bg-[#0D131F] shrink-0">
          <div className="flex flex-wrap items-center gap-2">
            {/* Search Input */}
            <div className="relative flex-1 min-w-[180px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by actor, action, target, or details..."
                className="w-full h-8 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg pl-8 pr-7 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200"
                  aria-label="Clear search"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>

            {/* Role Filter */}
            <select
              aria-label="Filter by actor role"
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
              className="h-8 bg-[#080C14] border border-[#1C2636] rounded-lg px-2.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
            >
              <option value="all">All Roles</option>
              <option value="admin">Admin</option>
              <option value="investigator">Investigator</option>
              <option value="viewer">Viewer</option>
            </select>

            {/* Case vs Global Scope */}
            <div className="inline-flex items-center h-8 bg-[#080C14] p-0.5 rounded-lg border border-[#1C2636] text-xs">
              <button
                type="button"
                onClick={() => setFilterMode('all')}
                className={`h-7 px-2.5 rounded-md font-medium transition-colors ${
                  filterMode === 'all'
                    ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                All Logs
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('case')}
                className={`h-7 px-2.5 rounded-md font-medium transition-colors ${
                  filterMode === 'case'
                    ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                Active Case
              </button>
            </div>
          </div>

          {/* Status / Category Chips */}
          <div className="flex items-center gap-1.5 overflow-x-auto scrollbar-none pb-0.5">
            {categoryChips.map((chip) => {
              const active = category === chip.id;
              return (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => setCategory(chip.id)}
                  className={`h-7 px-2.5 rounded-md text-[11px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#1A2438] text-white border-indigo-500/60'
                      : 'bg-[#080C14] text-slate-400 hover:text-slate-200 border-[#1C2636]'
                  }`}
                >
                  {chip.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Audit Entries List */}
        <div className="flex-1 overflow-y-auto p-5 pb-16 space-y-2.5 text-xs bg-[#080C14]">
          {filteredLogs.length === 0 ? (
            <div className="p-10 text-center text-slate-500 bg-[#0D131F] rounded-xl border border-[#1C2636]">
              No audit or delivery entries match the current filters.
            </div>
          ) : (
            filteredLogs.map(({ entry, status }) => (
              <div
                key={entry.id}
                className="p-3.5 rounded-xl bg-[#0D131F] border border-[#1C2636] hover:border-[#2A3A54] space-y-2 transition-colors"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono font-semibold text-indigo-300 bg-indigo-950/70 px-2 py-0.5 rounded border border-indigo-800/70 text-[11px]">
                      {entry.action}
                    </span>
                    <span
                      className={`font-mono text-[10px] font-semibold px-2 py-0.5 rounded border ${status.classes}`}
                    >
                      {status.label}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-400 font-mono tabular-nums flex items-center gap-1 shrink-0">
                    <Clock className="w-3 h-3 text-slate-500" />
                    {new Date(entry.timestamp).toLocaleString()}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-300">
                  <span className="font-medium text-slate-200">{entry.user_name || 'System'}</span>
                  <span className="font-mono uppercase text-[10px] px-1.5 py-0.5 rounded bg-[#080C14] border border-[#1C2636] text-sky-300">
                    {entry.user_role || 'viewer'}
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400 font-mono">
                    {entry.target_type}: <span className="text-slate-200">{entry.target_id}</span>
                  </span>
                  {entry.case_id && (
                    <>
                      <span className="text-slate-600">·</span>
                      <span className="text-slate-500 font-mono">{entry.case_id}</span>
                    </>
                  )}
                </div>

                {entry.details && (
                  <p className="text-[11px] text-slate-400 bg-[#080C14] px-2.5 py-2 rounded-lg border border-[#1C2636] font-mono leading-relaxed break-words">
                    {entry.details}
                  </p>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
