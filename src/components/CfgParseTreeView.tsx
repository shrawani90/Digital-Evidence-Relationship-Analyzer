import React, { useState, useEffect, useMemo } from 'react';
import { CFGAnalysis, ParseTreeNode, EvidenceEntity, DsctGraphHighlight } from '../types';
import {
  FolderTree,
  ChevronDown,
  ChevronRight,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Network,
} from 'lucide-react';

interface CfgParseTreeViewProps {
  cfgData: CFGAnalysis;
  entities?: EvidenceEntity[];
  onParseLine: (line: string) => void;
  onHighlightOnGraph?: (highlight: DsctGraphHighlight) => void;
}

function collectTerminals(node: ParseTreeNode): string[] {
  if (node.type === 'terminal' || !node.children || node.children.length === 0) {
    return [node.name];
  }
  return node.children.flatMap(collectTerminals);
}

function validateLogGrammar(line: string): { isValid: boolean; issues: string[] } {
  const trimmed = (line || '').trim();
  const issues: string[] = [];
  if (!trimmed) {
    return { isValid: false, issues: ['Log record is empty.'] };
  }

  const pipeParts = trimmed.split(' | ');
  const headerAction = pipeParts[0] || '';
  const metaPart = pipeParts[1];

  const headerTokens = headerAction.split(' ');
  const ts = headerTokens[0] || '';
  const level = headerTokens[1] || '';
  const actionTokens = headerTokens.slice(2).filter(Boolean);

  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(ts)) {
    issues.push(`HEADER → TIMESTAMP expects ISO-8601 format (YYYY-MM-DDTHH:MM:SS), got "${ts || 'empty'}".`);
  }
  if (!/^\[[A-Z0-9_-]+\]$/.test(level)) {
    issues.push(`HEADER → LEVEL expects bracketed severity token like [ALERT], got "${level || 'missing'}".`);
  }
  if (actionTokens.length < 3) {
    issues.push(
      `ACTION → ACTOR WS VERB WS TARGET requires 3 space-separated tokens, found ${actionTokens.length}.`
    );
  }
  if (pipeParts.length > 1 && (!metaPart || !metaPart.includes('='))) {
    issues.push(`METADATA → META_ATTR expects key=value after " | ", got "${metaPart || 'empty'}".`);
  }

  return { isValid: issues.length === 0, issues };
}

// Collapsible Recursive Tree Node Renderer with clean hairline connectors
const TreeNode: React.FC<{ node: ParseTreeNode; depth?: number; isLast?: boolean }> = ({
  node,
  depth = 0,
  isLast = true,
}) => {
  const [expanded, setExpanded] = useState(true);
  const isTerminal = node.type === 'terminal';
  const hasChildren = Boolean(node.children && node.children.length > 0);

  return (
    <div className={depth === 0 ? '' : 'relative pl-6 pt-2'}>
      {/* Hairline branch connector */}
      {depth > 0 && (
        <>
          <span
            aria-hidden="true"
            className={`absolute left-2 top-0 w-px bg-[#243247] ${isLast ? 'h-5' : 'bottom-0'}`}
          />
          <span aria-hidden="true" className="absolute left-2 top-5 w-4 h-px bg-[#243247]" />
        </>
      )}

      <div className="flex items-center gap-2 whitespace-nowrap">
        {hasChildren ? (
          <button
            type="button"
            onClick={() => setExpanded((e) => !e)}
            aria-label={expanded ? `Collapse ${node.name}` : `Expand ${node.name}`}
            className="w-5 h-5 rounded bg-[#0D131F] hover:bg-[#182438] border border-[#243247] flex items-center justify-center text-slate-400 hover:text-white shrink-0 transition-colors"
          >
            {expanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
          </button>
        ) : (
          <span className="w-2 h-2 rounded-full bg-emerald-500/70 shrink-0 ml-1.5 mr-1.5" aria-hidden="true" />
        )}

        <span
          className={`px-2.5 py-1 rounded-md text-xs font-mono tabular-nums font-medium border ${
            isTerminal
              ? 'bg-emerald-950/55 border-emerald-800/70 text-emerald-200'
              : 'bg-indigo-950/65 border-indigo-700/70 text-indigo-200'
          }`}
        >
          {node.name}
        </span>

        <span className="text-[11px] text-slate-500 font-mono">
          {isTerminal ? 'Terminal (Σ)' : `Non-Terminal (V) · depth ${depth}`}
        </span>
      </div>

      {hasChildren && expanded && (
        <div className="mt-0.5">
          {node.children!.map((child, idx) => (
            <TreeNode
              key={`${child.name}-${idx}`}
              node={child}
              depth={depth + 1}
              isLast={idx === node.children!.length - 1}
            />
          ))}
        </div>
      )}
    </div>
  );
};

export const CfgParseTreeView: React.FC<CfgParseTreeViewProps> = ({
  cfgData,
  entities = [],
  onParseLine,
  onHighlightOnGraph,
}) => {
  const [inputLog, setInputLog] = useState<string>(cfgData.parsed_line);

  useEffect(() => {
    setInputLog(cfgData.parsed_line);
  }, [cfgData.parsed_line]);

  const grammarCheck = useMemo(() => validateLogGrammar(cfgData.parsed_line), [cfgData.parsed_line]);
  const terminalYield = useMemo(() => collectTerminals(cfgData.parse_tree), [cfgData.parse_tree]);

  const presets = [
    {
      label: 'Valid Alert Record',
      expected: 'Accept',
      line: '2026-03-24T14:32:00 [ALERT] user:alice accessed file:passwords.kdbx | ip=192.168.1.105',
    },
    {
      label: 'Valid Exploit Execution',
      expected: 'Accept',
      line: '2026-03-28T09:15:30 [EXPLOIT] host:FIN-01 executed file:invoice_macro.vbs | sha256=2b3e85e2b4d32e92c2df',
    },
    {
      label: 'Valid Ledger Transfer',
      expected: 'Accept',
      line: '2026-04-01T02:00:10 [TRANSFER] user:bob routed_to account:GhostWalletX | status=completed',
    },
    {
      label: 'Malformed Log (Missing Timestamp & Level)',
      expected: 'Reject',
      line: 'alice downloaded passwords.kdbx',
    },
  ];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onParseLine(inputLog);
  };

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Unit Header */}
      <div className="pb-4 border-b border-[#1C2636] flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-emerald-400 font-mono">
            <FolderTree className="w-3.5 h-3.5" />
            <span>DSCT Unit 5 · Context-Free Grammars (CFG) &amp; Syntax Trees</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-white mt-1.5">
            Structured Forensic Log Grammar &amp; Parse Tree Derivation
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 max-w-3xl leading-relaxed">
            Type-2 Context-Free Grammars <span className="font-mono text-cyan-300">G = (V, Σ, R, S)</span> model
            hierarchically structured audit records. Syntax trees prove how raw log lines decompose into semantic
            headers, actor-verb-target actions, and forensic metadata.
          </p>
        </div>

        {onHighlightOnGraph && (
          <button
            type="button"
            onClick={() => {
              const rawTokens = terminalYield
                .map((t) => t.toLowerCase().replace(/^(user:|file:|host:|account:|ip=)/, '').trim())
                .filter((t) => t.length >= 3);
              const matched = entities
                .filter((ent) => {
                  const hay = [ent.id, ent.name, ent.description || '', ...Object.values(ent.metadata || {})]
                    .join(' ')
                    .toLowerCase();
                  return rawTokens.some((tok) => hay.includes(tok));
                })
                .map((e) => e.id);
              onHighlightOnGraph({
                unit: 'U5',
                title: `CFG Derivation Entities (${grammarCheck.isValid ? 'VALID' : 'SYNTAX ERROR'})`,
                subtitle: `Matched ${matched.length} entities from parsed terminals: ${terminalYield.slice(0, 4).join(' · ')}`,
                accent: 'emerald',
                nodeIds: matched.length > 0 ? matched : entities.map((e) => e.id),
              });
            }}
            className="flex items-center gap-1.5 h-9 px-3.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0 self-start lg:self-end"
          >
            <Network className="w-3.5 h-3.5 text-emerald-400" />
            <span>Highlight Parsed Tokens on Graph</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        {/* Grammar Definition & Form */}
        <div className="lg:col-span-1 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Grammar Production Rules (R)</h3>
            <span className="text-[11px] font-mono text-slate-400">Start: {cfgData.grammar.start_symbol}</span>
          </div>

          <div className="p-3.5 bg-[#080C14] rounded-lg border border-[#1C2636] font-mono tabular-nums text-xs text-emerald-300 space-y-1.5 overflow-x-auto">
            {cfgData.grammar.production_rules.map((rule, idx) => (
              <div key={idx} className="leading-relaxed whitespace-nowrap">
                {rule}
              </div>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="space-y-3 pt-3 border-t border-[#1C2636]">
            <label htmlFor="cfg-log-input" className="block text-xs font-medium text-slate-200">
              Input Log Record to Parse
            </label>
            <textarea
              id="cfg-log-input"
              value={inputLog}
              onChange={(e) => setInputLog(e.target.value)}
              rows={3}
              placeholder="YYYY-MM-DDTHH:MM:SS [LEVEL] actor verb target | key=val"
              className="w-full bg-[#080C14] border border-[#243247] focus:border-indigo-500 rounded-lg p-3 text-xs font-mono tabular-nums text-cyan-300 focus:outline-none resize-y"
            />
            <button
              type="submit"
              className="w-full h-9 bg-indigo-600 hover:bg-indigo-500 text-white rounded-lg text-xs font-medium transition-colors"
            >
              Parse Syntax Tree
            </button>
          </form>

          {/* Sample Presets */}
          <div className="space-y-2">
            <span className="text-xs font-medium text-slate-300 block">Sample Log Records</span>
            <div className="space-y-1.5">
              {presets.map((p, idx) => (
                <button
                  key={idx}
                  type="button"
                  onClick={() => {
                    setInputLog(p.line);
                    onParseLine(p.line);
                  }}
                  className="w-full text-left p-2.5 rounded-lg bg-[#080C14] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#2A3B58] transition-colors space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="font-medium text-slate-200 truncate">{p.label}</span>
                    <span
                      className={`font-mono shrink-0 ${
                        p.expected === 'Accept' ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {p.expected}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono tabular-nums text-slate-400 truncate">{p.line}</div>
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Visual Parse Tree */}
        <div className="lg:col-span-2 bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 space-y-4 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="text-sm font-semibold text-white block">Hierarchical CFG Parse Tree</span>
              <span className="text-[11px] font-mono text-slate-400">
                Click any non-terminal chevron to collapse or expand branches
              </span>
            </div>

            {grammarCheck.isValid ? (
              <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/55 border border-emerald-700/70 text-xs font-semibold text-emerald-200">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>ACCEPTED · Strict CFG Match</span>
              </div>
            ) : (
              <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-950/55 border border-rose-700/70 text-xs font-semibold text-rose-200">
                <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>REJECTED · Grammar Violation</span>
              </div>
            )}
          </div>

          {/* Grammar Failure Reasons when non-conforming */}
          {!grammarCheck.isValid && (
            <div className="p-3.5 rounded-lg bg-rose-950/35 border border-rose-800/60 text-xs text-rose-200 space-y-1.5">
              <div className="flex items-center gap-2 font-semibold text-rose-100">
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>Grammar Conformance Diagnostics (Fallback Tree Shown Below)</span>
              </div>
              <ul className="list-disc list-inside space-y-1 font-mono text-[11px] text-rose-200/90">
                {grammarCheck.issues.map((issue, idx) => (
                  <li key={idx} className="leading-relaxed">
                    {issue}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Smooth Horizontal & Vertical Scrollable Tree Canvas */}
          <div className="p-4 sm:p-5 bg-[#080C14] rounded-xl border border-[#1C2636] min-h-[340px] max-h-[520px] overflow-auto">
            <div className="min-w-max pr-6">
              <TreeNode node={cfgData.parse_tree} />
            </div>
          </div>

          {/* Derived Terminal Yield Strip */}
          <div className="p-3.5 bg-[#080C14] rounded-lg border border-[#1C2636] space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
              <span className="text-slate-300 font-medium">
                Derived Terminal Leaves ({terminalYield.length})
              </span>
              <div className="flex items-center gap-4 text-[11px]">
                <span className="flex items-center gap-1.5 text-indigo-300">
                  <span className="w-2.5 h-2.5 rounded-sm bg-indigo-950 border border-indigo-700 inline-block" />
                  Variable (V)
                </span>
                <span className="flex items-center gap-1.5 text-emerald-300">
                  <span className="w-2.5 h-2.5 rounded-sm bg-emerald-950 border border-emerald-700 inline-block" />
                  Terminal (Σ)
                </span>
              </div>
            </div>
            <div className="overflow-x-auto pb-1">
              <div className="inline-flex items-center gap-1.5 min-w-max font-mono tabular-nums text-[11px]">
                {terminalYield.map((leaf, idx) => (
                  <span
                    key={idx}
                    className="px-2 py-0.5 rounded bg-[#0D131F] border border-[#1C2636] text-emerald-300"
                  >
                    {leaf}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
