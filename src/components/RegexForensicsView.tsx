import React, { useState, useMemo } from 'react';
import { RegexCategoryMatch, EvidenceEntity, DsctGraphHighlight } from '../types';
import {
  FileSearch,
  Check,
  Terminal,
  Code,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Network,
} from 'lucide-react';

interface RegexForensicsViewProps {
  regexResults: Record<string, RegexCategoryMatch>;
  currentLogs: string;
  entities?: EvidenceEntity[];
  onUpdateLogs: (newLogs: string) => void;
  onAddEntity: (entity: EvidenceEntity) => void;
  onHighlightOnGraph?: (highlight: DsctGraphHighlight) => void;
}

const QUICK_PATTERNS = [
  { label: 'Users', pattern: 'user:\\w+' },
  { label: 'IPv4', pattern: '\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b' },
  { label: 'Hex / Hashes', pattern: '\\b[a-fA-F0-9]{16,64}\\b' },
  { label: 'Log Levels', pattern: '\\[[A-Z]+\\]' },
  { label: 'Test Invalid', pattern: '([a-z+' },
];

export const RegexForensicsView: React.FC<RegexForensicsViewProps> = ({
  regexResults,
  currentLogs,
  entities = [],
  onUpdateLogs,
  onAddEntity,
  onHighlightOnGraph,
}) => {
  const [customPattern, setCustomPattern] = useState<string>('user:\\w+');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [expandedCategories, setExpandedCategories] = useState<Record<string, boolean>>({});

  // Live deterministic evaluation of custom regex against currentLogs
  const customEval = useMemo(() => {
    const trimmed = customPattern.trim();
    if (!trimmed) {
      return {
        status: 'empty' as const,
        matches: [] as string[],
        error: 'Enter a regular expression pattern to match against the log stream.',
      };
    }
    try {
      const re = new RegExp(trimmed, 'g');
      const matches = Array.from(new Set(currentLogs.match(re) || []));
      return {
        status: matches.length > 0 ? ('matched' as const) : ('no_match' as const),
        matches,
        error: null,
      };
    } catch (err: any) {
      return {
        status: 'invalid' as const,
        matches: [] as string[],
        error: err?.message || 'Invalid regular expression syntax.',
      };
    }
  }, [customPattern, currentLogs]);

  const totalExtractedIocs = useMemo(
    () => Object.values(regexResults).reduce((sum, cat) => sum + (cat.matches?.length || 0), 0),
    [regexResults]
  );

  const handleImportMatchAsEntity = (val: string, type: EvidenceEntity['type']) => {
    const cleanId = val.replace(/[^a-zA-Z0-9_-]/g, '_');
    onAddEntity({
      id: cleanId,
      name: val,
      type,
      description: 'Extracted via Unit 4 forensic regex engine from raw investigation logs',
    });
    setCopiedKey(val);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unified Editorial Unit Header */}
      <div className="pb-4 border-b border-[#1C2636] flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-cyan-400 font-mono">
            <FileSearch className="w-3.5 h-3.5" />
            <span>DSCT Unit 4 · Regular Expressions &amp; Pattern Recognition</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-white mt-1.5">
            Forensic Log IOC Pattern Extraction Engine
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
            Regular expressions define Type-3 formal languages recognized by equivalent NFAs via Thompson&apos;s
            Construction. Edit the raw syslog stream or test custom regex patterns to extract Indicators of Compromise
            (IOCs) and promote them straight into the evidence graph.
          </p>
        </div>

        {onHighlightOnGraph && (
          <button
            type="button"
            onClick={() => {
              const allTokens = Array.from(
                new Set([
                  ...Object.values(regexResults).flatMap((c) => c.matches || []),
                  ...customEval.matches,
                ])
              ).map((t) => t.toLowerCase());

              const directMatches = entities
                .filter((ent) => {
                  const hay = [
                    ent.id,
                    ent.name,
                    ent.description || '',
                    ...Object.values(ent.metadata || {}),
                  ]
                    .join(' ')
                    .toLowerCase();
                  return allTokens.some((tok) => {
                    const bare = tok.replace(/^(user:|file:|host:|ip=)/, '');
                    return bare.length >= 3 && hay.includes(bare);
                  });
                })
                .map((e) => e.id);

              const fallbackMatches = entities
                .filter((e) => e.type === 'ip' || e.type === 'file' || e.type === 'account')
                .map((e) => e.id);

              const finalIds = directMatches.length > 0 ? directMatches : fallbackMatches;
              onHighlightOnGraph({
                unit: 'U4',
                title: `Regex IOC Matches (${totalExtractedIocs} extracted indicators)`,
                subtitle:
                  directMatches.length > 0
                    ? `Matched ${directMatches.length} graph entities directly against extracted log IOCs`
                    : `Showing ${finalIds.length} IOC-bearing artifact nodes (IPs, files, accounts)`,
                accent: 'cyan',
                nodeIds: finalIds,
              });
            }}
            className="flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 self-start lg:self-end"
          >
            <Network className="w-3.5 h-3.5 text-cyan-400" />
            <span>Highlight IOC Matches on Graph</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Left: Raw Log Editor & Custom Regex Tester */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>Raw Investigation Evidence Stream / Syslog</span>
            </span>
            <span className="text-[11px] font-mono tabular-nums text-slate-400">
              {currentLogs.split('\n').filter((l) => l.trim().length > 0).length} non-empty lines
            </span>
          </div>

          <textarea
            value={currentLogs}
            onChange={(e) => onUpdateLogs(e.target.value)}
            rows={10}
            className="w-full bg-[#080C14] font-mono tabular-nums text-xs text-slate-200 p-3.5 rounded-lg border border-[#243247] focus:outline-none focus:border-indigo-500 leading-relaxed resize-y"
            placeholder="Paste raw forensic logs, proxy outputs, or event records here..."
          />

          {/* Interactive Custom Regex Input */}
          <div className="pt-3 border-t border-[#1C2636] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="custom-regex-input" className="text-xs font-semibold text-slate-200">
                Custom Regular Expression Tester
              </label>

              {/* Explicit Match / No Match / Syntax Error Status Badge */}
              {customEval.status === 'matched' && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/70 text-[11px] font-mono tabular-nums text-emerald-300 font-semibold">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>ACCEPTED · {customEval.matches.length} Match{customEval.matches.length === 1 ? '' : 'es'}</span>
                </span>
              )}
              {customEval.status === 'no_match' && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-950/50 border border-amber-800/70 text-[11px] font-mono text-amber-300 font-semibold">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>NO MATCH · 0 Hits</span>
                </span>
              )}
              {customEval.status === 'invalid' && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-950/60 border border-rose-800/70 text-[11px] font-mono text-rose-300 font-semibold">
                  <XCircle className="w-3.5 h-3.5" />
                  <span>REJECTED · Syntax Error</span>
                </span>
              )}
            </div>

            <div className="flex gap-2">
              <input
                id="custom-regex-input"
                type="text"
                value={customPattern}
                onChange={(e) => setCustomPattern(e.target.value)}
                placeholder="e.g. user:\w+ or [a-z0-9]+Wallet"
                className="flex-1 h-9 bg-[#080C14] border border-[#243247] rounded-lg px-3 text-xs font-mono text-cyan-300 focus:outline-none focus:border-indigo-500"
              />
              <button
                type="button"
                onClick={() => setCustomPattern('')}
                disabled={!customPattern}
                className="h-9 px-3 bg-[#080C14] hover:bg-[#121A29] disabled:opacity-40 text-slate-300 border border-[#243247] rounded-lg text-xs font-medium transition-colors shrink-0"
              >
                Clear
              </button>
            </div>

            {/* Quick Pattern Buttons */}
            <div className="flex flex-wrap items-center gap-1.5">
              {QUICK_PATTERNS.map((qp) => (
                <button
                  key={qp.label}
                  type="button"
                  onClick={() => setCustomPattern(qp.pattern)}
                  className="px-2.5 py-1 rounded-md bg-[#080C14] hover:bg-[#141E30] border border-[#1C2636] hover:border-[#2C3D5A] text-[11px] font-mono text-slate-300 transition-colors whitespace-nowrap"
                >
                  {qp.label}
                </button>
              ))}
            </div>

            {/* Explicit Rejection / Failure Diagnostic */}
            {customEval.status === 'invalid' && (
              <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800/70 text-xs text-rose-200 flex items-start gap-2">
                <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold">Regular Expression Compilation Failed</div>
                  <p className="font-mono text-[11px] text-rose-200/90 break-words">{customEval.error}</p>
                </div>
              </div>
            )}

            {customEval.status === 'no_match' && (
              <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-800/50 text-xs text-amber-200 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>
                  Pattern <span className="font-mono text-amber-100">/{customPattern}/g</span> compiled cleanly, but zero
                  substrings matched the current log buffer.
                </span>
              </div>
            )}

            {customEval.status === 'matched' && (
              <div className="p-3.5 bg-[#080C14] rounded-lg border border-emerald-900/50 text-xs space-y-2">
                <div className="font-medium text-emerald-300 font-mono tabular-nums">
                  Unique Matches ({customEval.matches.length})
                </div>
                <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto pr-1">
                  {customEval.matches.map((m, idx) => (
                    <span
                      key={idx}
                      className="px-2 py-0.5 rounded bg-[#0D131F] border border-[#243247] font-mono tabular-nums text-cyan-200 text-xs break-all"
                    >
                      {m}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right: Recognized DSCT Regular Language Families */}
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold text-white flex items-center gap-2">
              <Code className="w-4 h-4 text-emerald-400" />
              <span>Extracted Forensic Indicators (IOC Families)</span>
            </span>
            <span className="text-xs font-mono tabular-nums text-cyan-300">
              {totalExtractedIocs} total IOCs
            </span>
          </div>

          <div className="space-y-3 max-h-[580px] overflow-y-auto pr-1">
            {Object.entries(regexResults).map(([key, data]) => {
              const matches = data.matches || [];
              const typeMap: Record<string, EvidenceEntity['type']> = {
                ipv4_address: 'ip',
                sha256_hash: 'file',
                file_path: 'file',
                email_account: 'account',
                cve_identifier: 'event',
                iso_timestamp: 'event',
              };
              const entityType: EvidenceEntity['type'] = typeMap[key] || 'file';
              const isExpanded = Boolean(expandedCategories[key]);
              const visibleMatches = isExpanded ? matches : matches.slice(0, 4);

              return (
                <div
                  key={key}
                  className="p-4 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h4 className="text-xs font-semibold text-slate-100">{data.name}</h4>
                      <span className="text-[11px] font-mono text-slate-400 block mt-0.5">
                        {data.dsct_family}
                      </span>
                    </div>
                    <span
                      className={`font-mono tabular-nums text-xs shrink-0 ${
                        matches.length > 0 ? 'text-emerald-400 font-semibold' : 'text-slate-500'
                      }`}
                    >
                      {matches.length} matched
                    </span>
                  </div>

                  {/* Full scrollable regex bar — never silently clips */}
                  <div className="px-2.5 py-1.5 bg-[#0D131F] rounded-md border border-[#1C2636] font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-nowrap">
                    {data.regex}
                  </div>

                  {matches.length > 0 ? (
                    <div className="space-y-1.5 pt-1">
                      {visibleMatches.map((m, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636] text-xs font-mono tabular-nums"
                        >
                          <span className="text-slate-200 break-all min-w-0 flex-1">{m}</span>
                          <button
                            type="button"
                            onClick={() => handleImportMatchAsEntity(m, entityType)}
                            className="flex items-center gap-1 text-[11px] font-sans font-medium text-indigo-300 hover:text-white bg-[#141E30] hover:bg-indigo-600 px-2.5 py-1 rounded-md border border-[#243247] transition-colors shrink-0 whitespace-nowrap"
                          >
                            {copiedKey === m ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                <span>Added</span>
                              </>
                            ) : (
                              <span>Add to Graph</span>
                            )}
                          </button>
                        </div>
                      ))}
                      {matches.length > 4 && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedCategories((prev) => ({ ...prev, [key]: !prev[key] }))
                          }
                          className="text-[11px] font-mono text-indigo-300 hover:text-indigo-200 pt-1"
                        >
                          {isExpanded ? 'Show fewer matches' : `Show all ${matches.length} matches`}
                        </button>
                      )}
                    </div>
                  ) : (
                    <span className="text-slate-500 text-xs font-mono block pt-1">
                      No matches in current evidence stream.
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
