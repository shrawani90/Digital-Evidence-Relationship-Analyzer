import React, { useState, useEffect, useMemo } from 'react';
import { CaseStudy, EvidenceEntity, EvidenceRelation, User } from '../types';
import {
  X,
  FolderOpen,
  Plus,
  Shield,
  Database,
  Link2,
  CheckCircle2,
  FilePlus2,
  Briefcase,
  AlertCircle,
  Lock,
  KeyRound,
  FileText,
  Sparkles,
  Layers,
  Loader2,
  Copy,
  Trash2,
  Download,
  Search,
  FileSpreadsheet,
  RotateCcw,
  ScanSearch,
} from 'lucide-react';
import { CaseDocumentIntake } from './CaseDocumentIntake';

export type CaseStarterTemplate = 'minimal' | 'intrusion' | 'blank';

export interface CreateCaseInput {
  title: string;
  incidentType: string;
  description: string;
  sampleLogs: string;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
}

interface CaseDashboardModalProps {
  isOpen: boolean;
  initialShowCreate?: boolean;
  cases: CaseStudy[];
  activeCaseId: string;
  currentUser: User;
  onSelectCase: (caseId: string) => void;
  onCreateCase: (newCase: CreateCaseInput) => Promise<{ ok: boolean; error?: string }>;
  onCloneCase?: (caseStudy: CaseStudy) => Promise<{ ok: boolean; error?: string }>;
  onDeleteCase?: (caseStudy: CaseStudy) => Promise<{ ok: boolean; error?: string }>;
  onSeedDemoData?: () => Promise<{ ok: boolean; message?: string; error?: string }>;
  onExportCaseSnapshot?: (caseStudy: CaseStudy, format: 'json' | 'csv') => void;
  onQuickSwitchToInvestigator?: () => Promise<void>;
  onOpenAuth?: () => void;
  onClose: () => void;
}

type CaseScopeFilter = 'all' | 'active' | 'builtin' | 'custom' | 'with_logs' | 'empty';

const BUILTIN_CASE_IDS = new Set(['case-darkvault', 'case-ransomware', 'case-crypto']);

const INCIDENT_PRESETS = [
  'Insider Threat & Data Exfiltration',
  'Ransomware & Lateral Movement',
  'Financial & Wire Fraud',
  'Cloud Account Compromise',
  'Supply Chain Intrusion',
  'Custom Classification',
];

function buildStarterTemplate(template: CaseStarterTemplate): {
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  sampleLogs: string;
} {
  const now = new Date().toISOString();
  if (template === 'blank') {
    return { entities: [], relations: [], sampleLogs: '' };
  }
  if (template === 'minimal') {
    return {
      entities: [
        {
          id: 'Suspect_A',
          name: 'Suspect A (Primary Target)',
          type: 'person',
          description: 'Primary individual of interest in this investigation',
          timestamp: now,
        },
        {
          id: 'Endpoint_Alpha',
          name: 'Endpoint Alpha (Seized Host)',
          type: 'device',
          description: 'Forensically imaged workstation or mobile unit',
          timestamp: now,
        },
      ],
      relations: [
        {
          id: `rel_init_${Date.now()}_1`,
          source: 'Suspect_A',
          target: 'Endpoint_Alpha',
          label: 'possesses',
          confidence: 0.95,
          timestamp: now,
        },
      ],
      sampleLogs: '',
    };
  }

  // Cyber Intrusion Starter (multi-hop graph + logs for immediate Warshall & Regex IOC analysis)
  return {
    entities: [
      {
        id: 'Suspect_Op',
        name: 'Operator Zero (Threat Actor)',
        type: 'person',
        description: 'Attributed threat operator coordinating intrusion activity',
        timestamp: now,
      },
      {
        id: 'Host_WS04',
        name: 'Workstation WS-04',
        type: 'device',
        description: 'Compromised corporate engineering workstation',
        timestamp: now,
        metadata: { hostname: 'WS-04.corp.local' },
      },
      {
        id: 'Archive_Vault',
        name: 'vault_export.tar.gz',
        type: 'file',
        description: 'Compressed archive staged prior to outbound transfer',
        timestamp: now,
        metadata: { sha256: '4f8c9b12a7e4d3091f2a5b6c7d8e9f0123456789abcdef0123456789abcdef01' },
      },
      {
        id: 'Event_Exfil',
        name: 'Outbound SFTP Burst',
        type: 'event',
        description: 'Anomalous encrypted transfer outside maintenance window',
        timestamp: now,
      },
      {
        id: 'IP_DropNode',
        name: 'IP 198.51.100.42',
        type: 'ip',
        description: 'External staging endpoint observed in firewall egress logs',
        timestamp: now,
        metadata: { asn: 'AS64512' },
      },
    ],
    relations: [
      {
        id: `rel_init_${Date.now()}_1`,
        source: 'Suspect_Op',
        target: 'Host_WS04',
        label: 'accessed',
        confidence: 0.94,
        timestamp: now,
      },
      {
        id: `rel_init_${Date.now()}_2`,
        source: 'Host_WS04',
        target: 'Archive_Vault',
        label: 'contains',
        confidence: 0.97,
        timestamp: now,
      },
      {
        id: `rel_init_${Date.now()}_3`,
        source: 'Archive_Vault',
        target: 'Event_Exfil',
        label: 'triggered',
        confidence: 0.91,
        timestamp: now,
      },
      {
        id: `rel_init_${Date.now()}_4`,
        source: 'Event_Exfil',
        target: 'IP_DropNode',
        label: 'transmitted_to',
        confidence: 0.89,
        timestamp: now,
      },
    ],
    sampleLogs: [
      '2026-04-12T02:14:09Z [ALERT] user:operator_zero logged_into host:WS-04 from ip=198.51.100.42',
      '2026-04-12T02:17:44Z [FILE] staged archive vault_export.tar.gz sha256=4f8c9b12a7e4d3091f2a5b6c7d8e9f0123456789abcdef0123456789abcdef01',
      '2026-04-12T02:21:18Z [NET] outbound SFTP transfer 184MB to 198.51.100.42:22 contact=ops-drop@proton-relay.example',
    ].join('\n'),
  };
}

export const CaseDashboardModal: React.FC<CaseDashboardModalProps> = ({
  isOpen,
  initialShowCreate = false,
  cases,
  activeCaseId,
  currentUser,
  onSelectCase,
  onCreateCase,
  onCloneCase,
  onDeleteCase,
  onSeedDemoData,
  onExportCaseSnapshot,
  onQuickSwitchToInvestigator,
  onOpenAuth,
  onClose,
}) => {
  const [showCreateForm, setShowCreateForm] = useState(initialShowCreate);
  const [createMode, setCreateMode] = useState<'document' | 'manual'>('document');
  const [title, setTitle] = useState('');
  const [presetType, setPresetType] = useState(INCIDENT_PRESETS[0]);
  const [customIncidentType, setCustomIncidentType] = useState('');
  const [description, setDescription] = useState('');
  const [template, setTemplate] = useState<CaseStarterTemplate>('minimal');
  const [sampleLogs, setSampleLogs] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<{ type: 'error' | 'success'; message: string } | null>(null);
  const [busyCaseId, setBusyCaseId] = useState<string | null>(null);
  const [isSeedingDemo, setIsSeedingDemo] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Case portfolio search & filters
  const [searchQuery, setSearchQuery] = useState('');
  const [scopeFilter, setScopeFilter] = useState<CaseScopeFilter>('all');
  const [incidentFilter, setIncidentFilter] = useState<string>('all');

  const canCreateCase = currentUser.role === 'admin' || currentUser.role === 'investigator';

  const uniqueIncidentTypes = useMemo(() => {
    const set = new Set<string>();
    cases.forEach((c) => {
      if (c.incidentType && c.incidentType.trim()) set.add(c.incidentType.trim());
    });
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [cases]);

  const filteredCases = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return cases.filter((c) => {
      if (scopeFilter === 'active' && c.id !== activeCaseId) return false;
      if (scopeFilter === 'builtin' && !BUILTIN_CASE_IDS.has(c.id)) return false;
      if (scopeFilter === 'custom' && BUILTIN_CASE_IDS.has(c.id)) return false;
      if (scopeFilter === 'with_logs' && !(c.sampleLogs && c.sampleLogs.trim().length > 0)) return false;
      if (scopeFilter === 'empty' && c.entities.length > 0) return false;
      if (incidentFilter !== 'all' && c.incidentType !== incidentFilter) return false;
      if (q) {
        const hay = [
          c.id,
          c.title,
          c.description,
          c.incidentType,
          ...c.entities.map((e) => `${e.id} ${e.name}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [cases, activeCaseId, searchQuery, scopeFilter, incidentFilter]);

  const hasActiveFilters = Boolean(searchQuery.trim() || scopeFilter !== 'all' || incidentFilter !== 'all');

  useEffect(() => {
    if (isOpen) {
      setShowCreateForm(initialShowCreate);
      setCreateMode('document');
      setFormError(null);
      setActionNotice(null);
      setConfirmDeleteId(null);
    }
  }, [isOpen, initialShowCreate]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleTemplateSelect = (nextTemplate: CaseStarterTemplate) => {
    setTemplate(nextTemplate);
    if (nextTemplate === 'intrusion' && !sampleLogs.trim()) {
      setSampleLogs(buildStarterTemplate('intrusion').sampleLogs);
    } else if (nextTemplate === 'blank') {
      setSampleLogs('');
    }
  };

  const resetForm = () => {
    setTitle('');
    setPresetType(INCIDENT_PRESETS[0]);
    setCustomIncidentType('');
    setDescription('');
    setTemplate('minimal');
    setSampleLogs('');
    setFormError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (!canCreateCase) {
      setFormError('Read-only Viewer accounts cannot create new cases. Sign in as an Investigator or Administrator.');
      return;
    }

    const cleanTitle = title.trim();
    const resolvedIncidentType =
      presetType === 'Custom Classification' ? customIncidentType.trim() : presetType;

    if (cleanTitle.length < 3) {
      setFormError('Case title must be at least 3 characters.');
      return;
    }
    if (cleanTitle.length > 120) {
      setFormError('Case title must be 120 characters or fewer.');
      return;
    }
    if (resolvedIncidentType.length < 2) {
      setFormError('Please specify an incident classification.');
      return;
    }

    const starter = buildStarterTemplate(template);
    setIsSubmitting(true);
    try {
      const result = await onCreateCase({
        title: cleanTitle,
        incidentType: resolvedIncidentType,
        description:
          description.trim() ||
          `Digital forensic investigation initialized by ${currentUser.name}.`,
        sampleLogs: sampleLogs.trim() || starter.sampleLogs,
        entities: starter.entities,
        relations: starter.relations,
      });

      if (!result.ok) {
        setFormError(result.error || 'Could not create forensic case file.');
        return;
      }

      resetForm();
      setShowCreateForm(false);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#0D131F] border border-[#1C2636] w-full max-w-4xl max-h-[88vh] rounded-2xl shadow-2xl overflow-hidden flex flex-col">
        {/* Header */}
        <div className="px-6 py-4 bg-[#080C14] border-b border-[#1C2636] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2.5 bg-indigo-950/70 rounded-xl border border-indigo-800/60 text-indigo-400 shrink-0">
              <Briefcase className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h2 className="text-base font-semibold text-white tracking-tight truncate">
                {showCreateForm ? 'Add & Scan Forensic Case Report' : 'Forensic Case Dashboard'}
              </h2>
              <p className="text-xs text-slate-400">
                {showCreateForm
                  ? 'Upload an official case PDF, document, image, or full written history to scan, check, and build the graph'
                  : 'Switch active investigations or open a new forensic case file'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {!showCreateForm && onSeedDemoData && (
              <button
                type="button"
                disabled={isSeedingDemo}
                onClick={async () => {
                  setActionNotice(null);
                  setIsSeedingDemo(true);
                  try {
                    const res = await onSeedDemoData();
                    if (!res.ok) {
                      setActionNotice({
                        type: 'error',
                        message: res.error || 'Unable to restore demo forensic cases.',
                      });
                    } else {
                      setActionNotice({
                        type: 'success',
                        message:
                          res.message ||
                          'Restored canonical demo forensic cases while preserving custom cases.',
                      });
                    }
                  } finally {
                    setIsSeedingDemo(false);
                  }
                }}
                title={
                  canCreateCase
                    ? 'Restore clean canonical sample forensic cases in SQLite without deleting custom or cloned cases'
                    : 'Requires Investigator/Admin role (click to verify server-enforced HTTP 403 RBAC check)'
                }
                className="flex items-center gap-1.5 h-8 px-2.5 rounded-lg text-xs font-medium bg-[#121A29] hover:bg-[#192438] text-slate-200 border border-[#243247] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                {isSeedingDemo ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-emerald-400" />
                ) : (
                  <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
                )}
                <span className="hidden sm:inline">{isSeedingDemo ? 'Restoring...' : 'Restore Demo'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setShowCreateForm((prev) => !prev);
                setFormError(null);
              }}
              className={`flex items-center gap-1.5 h-8 px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                showCreateForm
                  ? 'bg-[#121A29] hover:bg-[#192438] text-slate-200 border border-[#243247]'
                  : 'bg-indigo-600 hover:bg-indigo-500 text-white'
              }`}
            >
              {showCreateForm ? (
                <>
                  <FolderOpen className="w-3.5 h-3.5" />
                  <span>All Cases ({cases.length})</span>
                </>
              ) : (
                <>
                  <Plus className="w-3.5 h-3.5" />
                  <span>New Case</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-2 text-slate-400 hover:text-white rounded-lg hover:bg-[#121A29] transition-colors shrink-0"
              aria-label="Close Case Dashboard"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="p-6 overflow-y-auto space-y-5 flex-1">
          {showCreateForm ? (
            <div className="space-y-5">
              {/* Segmented Intake Mode Switch: Document Upload/Scan (Default) vs Manual Entry */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center p-1 rounded-lg bg-[#080C14] border border-[#1C2636] text-xs">
                  <button
                    type="button"
                    onClick={() => setCreateMode('document')}
                    className={`flex items-center gap-1.5 h-7 px-3 rounded-md font-medium transition-colors whitespace-nowrap ${
                      createMode === 'document'
                        ? 'bg-indigo-600 text-white'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <ScanSearch className="w-3.5 h-3.5" />
                    <span>Upload &amp; Scan Case Document</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setCreateMode('manual')}
                    className={`flex items-center gap-1.5 h-7 px-3 rounded-md font-medium transition-colors whitespace-nowrap ${
                      createMode === 'manual'
                        ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <FilePlus2 className="w-3.5 h-3.5" />
                    <span>Manual / Templates</span>
                  </button>
                </div>
                <span className="text-[11px] text-slate-500">
                  {createMode === 'document'
                    ? 'PDF · Word/ODT · Scanned Images · Full Written Report'
                    : 'Quick manual case creation with starter graph templates'}
                </span>
              </div>

              {createMode === 'document' ? (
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
                  onCancel={() => {
                    setShowCreateForm(false);
                    setFormError(null);
                  }}
                />
              ) : (
                <>
                  {/* RBAC notice for Viewer / Guest users */}
                  {!canCreateCase && (
                    <div className="bg-amber-950/35 border border-amber-800/60 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="flex items-start gap-2.5 text-xs text-amber-200">
                        <Lock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                        <div className="space-y-0.5">
                          <p className="font-semibold text-amber-100">
                            Investigator or Administrator Session Required
                          </p>
                          <p className="text-amber-200/80 leading-relaxed">
                            You are signed in as{' '}
                            <span className="font-medium text-amber-100">{currentUser.name}</span> (
                            <span className="font-mono uppercase">{currentUser.role}</span>). Creating a new
                            case writes to SQLite and the chain-of-custody audit log.
                          </p>
                        </div>
                      </div>
                      {onOpenAuth && (
                        <button
                          type="button"
                          onClick={() => {
                            onClose();
                            onOpenAuth();
                          }}
                          className="flex items-center justify-center gap-1.5 h-8 px-3.5 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 border border-amber-600/60 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors"
                        >
                          <KeyRound className="w-3.5 h-3.5" />
                          <span>Sign In as Investigator</span>
                        </button>
                      )}
                    </div>
                  )}

                  {formError && (
                    <div className="bg-rose-950/40 border border-rose-800/70 rounded-xl px-4 py-3 flex items-start gap-2.5 text-xs text-rose-200">
                      <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <span className="leading-relaxed">{formError}</span>
                    </div>
                  )}

              <form onSubmit={handleSubmit} className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {/* Case Title */}
                  <div>
                    <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                      Case Title <span className="text-rose-400">*</span>
                    </label>
                    <input
                      type="text"
                      required
                      maxLength={120}
                      placeholder="e.g., Operation Cobalt: Wire Fraud Chain"
                      value={title}
                      onChange={(e) => setTitle(e.target.value)}
                      disabled={!canCreateCase || isSubmitting}
                      className="w-full h-10 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3.5 text-xs text-slate-100 placeholder-slate-500 outline-none disabled:opacity-50"
                    />
                  </div>

                  {/* Incident Classification */}
                  <div>
                    <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                      Incident Classification <span className="text-rose-400">*</span>
                    </label>
                    <select
                      value={presetType}
                      onChange={(e) => setPresetType(e.target.value)}
                      disabled={!canCreateCase || isSubmitting}
                      className="w-full h-10 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3 text-xs text-slate-100 outline-none disabled:opacity-50"
                    >
                      {INCIDENT_PRESETS.map((preset) => (
                        <option key={preset} value={preset}>
                          {preset}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {presetType === 'Custom Classification' && (
                  <div>
                    <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                      Custom Classification Label <span className="text-rose-400">*</span>
                    </label>
                    <input
                      type="text"
                      required
                      maxLength={100}
                      placeholder="e.g., Espionage & Credential Harvesting"
                      value={customIncidentType}
                      onChange={(e) => setCustomIncidentType(e.target.value)}
                      disabled={!canCreateCase || isSubmitting}
                      className="w-full h-10 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3.5 text-xs text-slate-100 placeholder-slate-500 outline-none disabled:opacity-50"
                    />
                  </div>
                )}

                {/* Investigation Scope / Description */}
                <div>
                  <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
                    Brief Description & Investigation Scope
                  </label>
                  <textarea
                    rows={2}
                    maxLength={1000}
                    placeholder="Summarize suspected actors, targeted assets, acquisition window, and primary questions..."
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    disabled={!canCreateCase || isSubmitting}
                    className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3.5 py-2.5 text-xs text-slate-100 placeholder-slate-500 outline-none resize-none disabled:opacity-50"
                  />
                </div>

                {/* Starting Evidence Template Selector */}
                <div>
                  <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-2">
                    Starting Evidence Template
                  </label>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    {[
                      {
                        id: 'minimal' as CaseStarterTemplate,
                        name: 'Minimal Starter',
                        badge: '2 Entities · 1 Link',
                        desc: 'Seeds Suspect_A and Endpoint_Alpha so you can expand immediately.',
                        icon: Layers,
                      },
                      {
                        id: 'intrusion' as CaseStarterTemplate,
                        name: 'Cyber Intrusion Chain',
                        badge: '5 Entities · 4 Links + Logs',
                        desc: 'Pre-wired 4-hop chain with sample IOC logs for Warshall & Regex.',
                        icon: Sparkles,
                      },
                      {
                        id: 'blank' as CaseStarterTemplate,
                        name: 'Blank Case File',
                        badge: '0 Entities · Empty',
                        desc: 'Start completely clean or import your own CSV / JSON evidence.',
                        icon: FilePlus2,
                      },
                    ].map((opt) => {
                      const Icon = opt.icon;
                      const selected = template === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          disabled={!canCreateCase || isSubmitting}
                          onClick={() => handleTemplateSelect(opt.id)}
                          className={`text-left p-3.5 rounded-xl border transition-all disabled:opacity-50 ${
                            selected
                              ? 'bg-[#121B2E] border-indigo-500/80 ring-1 ring-indigo-500/40'
                              : 'bg-[#080C14] border-[#1C2636] hover:border-[#2C3C56]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 mb-1.5">
                            <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                              <Icon className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                              {opt.name}
                            </span>
                            {selected && <CheckCircle2 className="w-3.5 h-3.5 text-indigo-400 shrink-0" />}
                          </div>
                          <div className="text-[11px] font-mono text-indigo-300/90 mb-1">{opt.badge}</div>
                          <p className="text-[11px] text-slate-400 leading-relaxed">{opt.desc}</p>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Optional Raw Forensic Logs */}
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      <FileText className="w-3.5 h-3.5 text-slate-500" />
                      <span>Initial Raw Forensic Logs (Optional — powers Unit 4 Regex IOCs)</span>
                    </label>
                    <span className="text-[11px] font-mono tabular-nums text-slate-500">
                      {sampleLogs.length} / 20,000
                    </span>
                  </div>
                  <textarea
                    rows={3}
                    maxLength={20000}
                    placeholder="Paste initial syslog, firewall, or auth lines (IPs, SHA-256 hashes, emails, timestamps)..."
                    value={sampleLogs}
                    onChange={(e) => setSampleLogs(e.target.value)}
                    disabled={!canCreateCase || isSubmitting}
                    className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3.5 py-2.5 text-xs font-mono text-slate-200 placeholder-slate-600 outline-none resize-y disabled:opacity-50"
                  />
                </div>

                {/* Form Actions */}
                <div className="flex items-center justify-between gap-3 pt-2 border-t border-[#1C2636]">
                  <p className="text-[11px] text-slate-500">
                    Persists to SQLite <code className="font-mono text-slate-400">cases</code> & records{' '}
                    <code className="font-mono text-slate-400">CREATE_CASE</code> in audit log.
                  </p>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setShowCreateForm(false);
                        setFormError(null);
                      }}
                      className="h-9 px-4 bg-[#121A29] hover:bg-[#192438] text-slate-300 border border-[#1C2636] rounded-lg text-xs font-medium transition-colors"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={!canCreateCase || isSubmitting}
                      className="flex items-center gap-2 h-9 px-5 bg-indigo-600 hover:bg-indigo-500 disabled:bg-indigo-950/60 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium text-xs rounded-lg transition-colors"
                    >
                      {isSubmitting ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Creating Case...</span>
                        </>
                      ) : (
                        <>
                          <FilePlus2 className="w-3.5 h-3.5" />
                          <span>Create &amp; Open Case</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </form>
                </>
              )}
            </div>
          ) : (
            /* Case Portfolio Grid with Switch, Clone, Delete (RBAC), and Snapshot Export */
            <div className="space-y-4">
              {actionNotice && (
                <div
                  className={`rounded-xl px-4 py-3 flex items-start justify-between gap-2.5 text-xs border ${
                    actionNotice.type === 'error'
                      ? 'bg-rose-950/40 border-rose-800/70 text-rose-200'
                      : 'bg-emerald-950/40 border-emerald-800/70 text-emerald-200'
                  }`}
                >
                  <div className="flex items-start gap-2">
                    {actionNotice.type === 'error' ? (
                      <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    )}
                    <span className="leading-relaxed">{actionNotice.message}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActionNotice(null)}
                    className="text-slate-400 hover:text-white shrink-0"
                    aria-label="Dismiss message"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              {/* Compact Case Search & Filter Controls */}
              <div className="bg-[#080C14] border border-[#1C2636] rounded-xl p-3 space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 min-w-[200px] h-8 flex items-center bg-[#0D131F] border border-[#1C2636] focus-within:border-indigo-500 rounded-lg transition-colors">
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 pointer-events-none" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search cases by title, ID, summary, or entity..."
                      aria-label="Search forensic cases"
                      className="w-full h-full bg-transparent pl-8 pr-7 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
                    />
                    {searchQuery && (
                      <button
                        type="button"
                        onClick={() => setSearchQuery('')}
                        className="absolute right-2 text-slate-500 hover:text-slate-200 p-0.5"
                        title="Clear case search"
                        aria-label="Clear case search"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>

                  <select
                    aria-label="Filter by incident classification"
                    value={incidentFilter}
                    onChange={(e) => setIncidentFilter(e.target.value)}
                    title="Filter cases by incident classification"
                    className="h-8 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-2.5 text-xs text-slate-200 focus:outline-none max-w-[220px]"
                  >
                    <option value="all">All Classifications</option>
                    {uniqueIncidentTypes.map((type) => (
                      <option key={type} value={type}>
                        {type}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1 overflow-x-auto max-w-full scrollbar-none pb-0.5">
                    {(
                      [
                        { id: 'all', label: `All (${cases.length})` },
                        { id: 'active', label: 'Active' },
                        { id: 'builtin', label: 'Built-in' },
                        { id: 'custom', label: 'Custom / Cloned' },
                        { id: 'with_logs', label: 'Has Logs' },
                        { id: 'empty', label: 'Empty' },
                      ] as Array<{ id: CaseScopeFilter; label: string }>
                    ).map((chip) => {
                      const active = scopeFilter === chip.id;
                      return (
                        <button
                          key={chip.id}
                          type="button"
                          onClick={() => setScopeFilter(chip.id)}
                          className={`h-6 px-2.5 rounded-md text-[11px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                            active
                              ? 'bg-[#1A2438] text-white border-indigo-500/60'
                              : 'bg-[#0D131F] text-slate-400 hover:text-slate-200 border-[#1C2636]'
                          }`}
                        >
                          {chip.label}
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 shrink-0">
                    <span>
                      Showing {filteredCases.length} of {cases.length}
                    </span>
                    {hasActiveFilters && (
                      <button
                        type="button"
                        onClick={() => {
                          setSearchQuery('');
                          setScopeFilter('all');
                          setIncidentFilter('all');
                        }}
                        className="font-sans text-indigo-400 hover:text-indigo-300 underline underline-offset-2"
                      >
                        Reset
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {filteredCases.length === 0 ? (
                <div className="p-8 text-center bg-[#080C14] border border-[#1C2636] rounded-xl space-y-2.5">
                  <p className="text-xs text-slate-300 font-medium">
                    No forensic cases match your current search or filter criteria.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setSearchQuery('');
                      setScopeFilter('all');
                      setIncidentFilter('all');
                    }}
                    className="h-8 px-3 rounded-lg bg-[#121A29] hover:bg-[#192438] border border-[#243247] text-xs font-medium text-indigo-300 transition-colors"
                  >
                    Clear search &amp; filters
                  </button>
                </div>
              ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {filteredCases.map((c) => {
                  const isActive = c.id === activeCaseId;
                  const isBusy = busyCaseId === c.id;
                  const isConfirmingDelete = confirmDeleteId === c.id;
                  return (
                    <div
                      key={c.id}
                      onClick={() => onSelectCase(c.id)}
                      className={`group cursor-pointer rounded-xl p-5 border transition-all flex flex-col justify-between ${
                        isActive
                          ? 'bg-[#111A2C] border-indigo-500/80 ring-1 ring-indigo-500/30'
                          : 'bg-[#080C14] border-[#1C2636] hover:border-[#2E3F5C] hover:bg-[#0B111E]'
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2 mb-2.5">
                          <span
                            className="text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded bg-[#121A29] border border-[#243247] text-indigo-300 truncate max-w-[70%]"
                            title={c.incidentType}
                          >
                            {c.incidentType}
                          </span>
                          {isActive && (
                            <span className="flex items-center gap-1 text-[10px] font-semibold text-emerald-400 shrink-0">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              <span>Active</span>
                            </span>
                          )}
                        </div>

                        <h3 className="text-sm font-semibold text-white group-hover:text-indigo-200 transition-colors mb-1">
                          {c.title}
                        </h3>
                        <div className="text-[10px] font-mono text-slate-500 mb-1.5 truncate" title={c.id}>
                          ID: {c.id}
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed line-clamp-2 mb-4">
                          {c.description}
                        </p>
                      </div>

                      <div className="space-y-3 pt-3 border-t border-[#1C2636]">
                        <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-400">
                          <div className="flex items-center gap-3.5">
                            <span className="flex items-center gap-1.5">
                              <Database className="w-3.5 h-3.5 text-sky-400" />
                              <span>{c.entities.length} entities</span>
                            </span>
                            <span className="flex items-center gap-1.5">
                              <Link2 className="w-3.5 h-3.5 text-violet-400" />
                              <span>{c.relations.length} links</span>
                            </span>
                          </div>
                          <span className="text-indigo-400 font-sans font-medium group-hover:translate-x-0.5 transition-transform">
                            {isActive ? 'Inspecting' : 'Open →'}
                          </span>
                        </div>

                        {/* Case Actions: JSON/CSV Snapshot Export, Clone (RBAC), Delete (RBAC) */}
                        <div
                          className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#141E2F]"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="flex flex-wrap items-center gap-1.5">
                            {onExportCaseSnapshot && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => onExportCaseSnapshot(c, 'json')}
                                  className="flex items-center gap-1 h-7 px-2 rounded-md bg-[#0D131F] hover:bg-[#162134] border border-[#1C2636] text-[11px] text-slate-300 hover:text-white transition-colors"
                                  title="Export structured JSON snapshot (metadata, entities, relations, and active DSCT context)"
                                >
                                  <Download className="w-3 h-3 text-sky-400" />
                                  <span>JSON</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => onExportCaseSnapshot(c, 'csv')}
                                  className="flex items-center gap-1 h-7 px-2 rounded-md bg-[#0D131F] hover:bg-[#162134] border border-[#1C2636] text-[11px] text-slate-300 hover:text-white transition-colors"
                                  title="Export spreadsheet-ready CSV snapshot (entities, relations, and multi-hop paths)"
                                >
                                  <FileSpreadsheet className="w-3 h-3 text-emerald-400" />
                                  <span>CSV</span>
                                </button>
                              </>
                            )}
                            {onCloneCase && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={async () => {
                                  setActionNotice(null);
                                  setBusyCaseId(c.id);
                                  try {
                                    const res = await onCloneCase(c);
                                    if (!res.ok) {
                                      setActionNotice({
                                        type: 'error',
                                        message: res.error || 'Unable to clone forensic case.',
                                      });
                                    } else {
                                      setActionNotice({
                                        type: 'success',
                                        message: `Cloned "${c.title}" and switched to the new copy.`,
                                      });
                                    }
                                  } finally {
                                    setBusyCaseId(null);
                                  }
                                }}
                                className="flex items-center gap-1 h-7 px-2 rounded-md bg-[#0D131F] hover:bg-[#162134] border border-[#1C2636] text-[11px] text-slate-300 hover:text-white transition-colors disabled:opacity-50"
                                title={
                                  canCreateCase
                                    ? 'Clone this case in SQLite'
                                    : 'Requires Investigator/Admin (click to test server HTTP 403 RBAC check)'
                                }
                              >
                                {isBusy ? (
                                  <Loader2 className="w-3 h-3 animate-spin text-indigo-400" />
                                ) : (
                                  <Copy className="w-3 h-3 text-indigo-400" />
                                )}
                                <span>Clone</span>
                              </button>
                            )}
                          </div>

                          {onDeleteCase && cases.length > 1 && (
                            <div className="flex items-center gap-1">
                              {isConfirmingDelete ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={async () => {
                                      setActionNotice(null);
                                      setBusyCaseId(c.id);
                                      try {
                                        const res = await onDeleteCase(c);
                                        setConfirmDeleteId(null);
                                        if (!res.ok) {
                                          setActionNotice({
                                            type: 'error',
                                            message: res.error || 'Unable to delete case.',
                                          });
                                        } else {
                                          setActionNotice({
                                            type: 'success',
                                            message: `Deleted forensic case "${c.title}".`,
                                          });
                                        }
                                      } finally {
                                        setBusyCaseId(null);
                                      }
                                    }}
                                    className="h-7 px-2 rounded-md bg-rose-600 hover:bg-rose-500 text-[11px] font-medium text-white transition-colors"
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(null)}
                                    className="h-7 px-2 rounded-md bg-[#121A29] hover:bg-[#1A253B] text-[11px] text-slate-300 transition-colors"
                                  >
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => setConfirmDeleteId(c.id)}
                                  className="flex items-center gap-1 h-7 px-2 rounded-md bg-[#0D131F] hover:bg-rose-950/60 border border-[#1C2636] hover:border-rose-700/60 text-[11px] text-slate-400 hover:text-rose-300 transition-colors"
                                  title={
                                    canCreateCase
                                      ? 'Delete this forensic case'
                                      : 'Requires Investigator/Admin (click to test server HTTP 403 RBAC check)'
                                  }
                                >
                                  <Trash2 className="w-3 h-3" />
                                  <span>Delete</span>
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
              )}
            </div>
          )}
        </div>

        {/* Footer RBAC Summary */}
        <div className="px-6 py-3 bg-[#080C14] border-t border-[#1C2636] flex items-center justify-between text-[11px] text-slate-400 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <Shield className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span className="truncate">
              Signed in as <strong className="text-slate-200">{currentUser.name}</strong> (
              <span className="uppercase font-mono text-indigo-400">{currentUser.role}</span>)
            </span>
          </div>
          <span className="font-mono tabular-nums text-slate-500 shrink-0">
            {cases.length} Case {cases.length === 1 ? 'File' : 'Files'}
          </span>
        </div>
      </div>
    </div>
  );
};
