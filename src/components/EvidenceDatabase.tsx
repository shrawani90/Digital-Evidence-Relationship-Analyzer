import React, { useState, useRef } from 'react';
import {
  EvidenceEntity,
  EvidenceRelation,
  EntityType,
  CaseStudy,
} from '../types';
import {
  Plus,
  Trash2,
  Pencil,
  Search,
  Database,
  Link,
  FolderOpen,
  Upload,
  Download,
  FileSpreadsheet,
  AlertCircle,
  X,
} from 'lucide-react';

export interface DbMutationResult {
  ok: boolean;
  error?: string;
  message?: string;
  entityId?: string;
  relation?: EvidenceRelation;
}

export interface InitialEntityLinkInput {
  direction: 'outgoing' | 'incoming';
  peerEntityId: string;
  label: string;
}

const PREDICATE_PRESETS_BY_TYPE: Record<EntityType, string[]> = {
  person: ['owns', 'operates', 'accessed', 'logged_into', 'triggered', 'communicated_with'],
  device: ['contains', 'connected_to', 'executed', 'authenticated_to', 'beacons_to', 'exfiltrated_to'],
  file: ['accessed_by', 'executed', 'harvested_tokens_for', 'routed_funds_to', 'modified'],
  account: ['authenticated_to', 'connected_from', 'deposited_in', 'transferred_to', 'uses'],
  event: ['triggered', 'connected_to', 'exfiltrated_to', 'broadcasted'],
  ip: ['connected_to', 'connected_from', 'beacons_to', 'communicated_with'],
};

interface EvidenceDatabaseProps {
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  cases: CaseStudy[];
  activeCaseId: string;
  onSelectCase: (caseId: string) => void;
  onAddEntity: (
    entity: EvidenceEntity,
    initialLink?: InitialEntityLinkInput
  ) => Promise<DbMutationResult> | void;
  onUpdateEntity?: (originalId: string, entity: EvidenceEntity) => Promise<DbMutationResult> | void;
  onDeleteEntity: (id: string) => Promise<DbMutationResult> | void;
  onAddRelation: (relation: EvidenceRelation) => Promise<DbMutationResult> | void;
  onUpdateRelation?: (relation: EvidenceRelation) => Promise<DbMutationResult> | void;
  onDeleteRelation: (id: string) => Promise<DbMutationResult> | void;
  onImportCaseJson?: (importedCase: {
    entities: EvidenceEntity[];
    relations: EvidenceRelation[];
    title?: string;
  }) => Promise<DbMutationResult> | void;
  onImportCsvRelations?: (
    rows: Array<{ source: string; target: string; label: string }>
  ) => Promise<DbMutationResult> | void;
  onOpenNewCase?: () => void;
  onExportCaseSnapshot?: (caseStudy: CaseStudy, format: 'json' | 'csv') => void;
  onViewPathOnGraph?: (sourceId: string, targetId?: string) => void;
}

function parseCsvLine(line: string): string[] {
  const cols: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cols.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  cols.push(cur.trim());
  return cols;
}

export const EvidenceDatabase: React.FC<EvidenceDatabaseProps> = ({
  entities,
  relations,
  cases,
  activeCaseId,
  onSelectCase,
  onAddEntity,
  onUpdateEntity,
  onDeleteEntity,
  onAddRelation,
  onUpdateRelation,
  onDeleteRelation,
  onImportCaseJson,
  onImportCsvRelations,
  onOpenNewCase,
  onExportCaseSnapshot,
  onViewPathOnGraph,
}) => {
  const [activeTab, setActiveTab] = useState<'entities' | 'relations'>('entities');
  const [searchQuery, setSearchQuery] = useState('');
  const [caseFilterQuery, setCaseFilterQuery] = useState('');
  const [filterType, setFilterType] = useState<string>('all');
  const [uploadStatus, setUploadStatus] = useState<{
    type: 'info' | 'error';
    text: string;
    graphFocus?: { source: string; target?: string };
  } | null>(null);
  const [saving, setSaving] = useState(false);

  // Modals (Add or Edit)
  const [showEntityModal, setShowEntityModal] = useState(false);
  const [editingEntityId, setEditingEntityId] = useState<string | null>(null);
  const [entityFormError, setEntityFormError] = useState<string | null>(null);

  const [showRelationModal, setShowRelationModal] = useState(false);
  const [editingRelationId, setEditingRelationId] = useState<string | null>(null);
  const [relationFormError, setRelationFormError] = useState<string | null>(null);

  // Entity Form State
  const [entityIdInput, setEntityIdInput] = useState('');
  const [entityNameInput, setEntityNameInput] = useState('');
  const [entityTypeInput, setEntityTypeInput] = useState<EntityType>('person');
  const [entityDescInput, setEntityDescInput] = useState('');

  // Optional Immediate Path Link State when adding a new Entity
  const [linkOnCreate, setLinkOnCreate] = useState<boolean>(false);
  const [linkDirection, setLinkDirection] = useState<'outgoing' | 'incoming'>('outgoing');
  const [linkPeerId, setLinkPeerId] = useState<string>('');
  const [linkPredicate, setLinkPredicate] = useState<string>('owns');

  // Relation Form State
  const [relSourceInput, setRelSourceInput] = useState('');
  const [relTargetInput, setRelTargetInput] = useState('');
  const [relLabelInput, setRelLabelInput] = useState('accessed');

  const fileInputRef = useRef<HTMLInputElement>(null);

  const filteredEntities = entities.filter((e) => {
    if (filterType !== 'all' && e.type !== filterType) return false;
    if (
      searchQuery &&
      !e.name.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !e.id.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !(e.description || '').toLowerCase().includes(searchQuery.toLowerCase())
    ) {
      return false;
    }
    return true;
  });

  const filteredRelations = relations.filter((r) => {
    if (
      searchQuery &&
      !r.source.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !r.target.toLowerCase().includes(searchQuery.toLowerCase()) &&
      !r.label.toLowerCase().includes(searchQuery.toLowerCase())
    ) {
      return false;
    }
    return true;
  });

  const openAddEntityModal = (presetType: EntityType = 'person') => {
    setEditingEntityId(null);
    setEntityIdInput('');
    setEntityNameInput('');
    setEntityTypeInput(presetType);
    setEntityDescInput('');
    setLinkOnCreate(entities.length > 0 && (presetType === 'person' || presetType === 'device'));
    setLinkDirection('outgoing');
    setLinkPeerId(entities[0]?.id || '');
    setLinkPredicate(PREDICATE_PRESETS_BY_TYPE[presetType][0] || 'accessed');
    setEntityFormError(null);
    setShowEntityModal(true);
  };

  const openEditEntityModal = (entity: EvidenceEntity) => {
    setEditingEntityId(entity.id);
    setEntityIdInput(entity.id);
    setEntityNameInput(entity.name);
    setEntityTypeInput(entity.type);
    setEntityDescInput(entity.description || '');
    setLinkOnCreate(false);
    setEntityFormError(null);
    setShowEntityModal(true);
  };

  const openAddRelationModal = (prefillSource?: string, prefillTarget?: string) => {
    setEditingRelationId(null);
    const src = prefillSource || '';
    const dst = prefillTarget && prefillTarget !== src ? prefillTarget : '';
    setRelSourceInput(src);
    setRelTargetInput(dst);
    const srcEntity = entities.find((e) => e.id === src);
    setRelLabelInput(srcEntity ? PREDICATE_PRESETS_BY_TYPE[srcEntity.type][0] : 'accessed');
    setRelationFormError(null);
    setShowRelationModal(true);
  };

  const openEditRelationModal = (rel: EvidenceRelation) => {
    setEditingRelationId(rel.id);
    setRelSourceInput(rel.source);
    setRelTargetInput(rel.target);
    setRelLabelInput(rel.label);
    setRelationFormError(null);
    setShowRelationModal(true);
  };

  const handleSubmitEntity = async (e: React.FormEvent) => {
    e.preventDefault();
    setEntityFormError(null);
    const normalizedId = entityIdInput.trim().replace(/[\s|]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
    const cleanName = entityNameInput.trim();
    if (!normalizedId || !cleanName) {
      setEntityFormError('Entity identifier and display name are required.');
      return;
    }

    if (!editingEntityId && entities.some((item) => item.id.toLowerCase() === normalizedId.toLowerCase())) {
      setEntityFormError(`An entity with ID "${normalizedId}" already exists in this case.`);
      return;
    }

    let initialLink: InitialEntityLinkInput | undefined;
    if (!editingEntityId && linkOnCreate && entities.length > 0) {
      const cleanPred = linkPredicate.trim();
      if (!linkPeerId) {
        setEntityFormError('Select an existing entity to connect this new entity to, or uncheck "Connect to Path Immediately".');
        return;
      }
      if (!cleanPred) {
        setEntityFormError('Enter a relation predicate label (e.g., owns, operates, connected_to) for the initial path.');
        return;
      }
      if (linkPeerId.toLowerCase() === normalizedId.toLowerCase()) {
        setEntityFormError('Initial path must connect to a distinct existing entity.');
        return;
      }
      initialLink = {
        direction: linkDirection,
        peerEntityId: linkPeerId,
        label: cleanPred,
      };
    }

    const existing = editingEntityId ? entities.find((x) => x.id === editingEntityId) : undefined;
    const payload: EvidenceEntity = {
      id: editingEntityId ? editingEntityId : normalizedId,
      name: cleanName,
      type: entityTypeInput,
      description: entityDescInput.trim() || undefined,
      timestamp: existing?.timestamp,
      metadata: existing?.metadata,
    };

    setSaving(true);
    try {
      const result = editingEntityId && onUpdateEntity
        ? await onUpdateEntity(editingEntityId, payload)
        : await onAddEntity(payload, initialLink);

      if (result && !result.ok) {
        setEntityFormError(result.error || 'Unable to save entity to SQLite.');
        return;
      }
      setShowEntityModal(false);
      if (!editingEntityId) {
        const savedId = result?.entityId || payload.id;
        const linkedRel = result?.relation;
        if (linkedRel) {
          setUploadStatus({
            type: 'info',
            text: `Saved ${payload.type} "${payload.name}" (${savedId}) and linked path ${linkedRel.source} —[${linkedRel.label}]→ ${linkedRel.target} in SQLite.`,
            graphFocus: { source: linkedRel.source, target: linkedRel.target },
          });
        } else {
          setUploadStatus({
            type: 'info',
            text: `Saved ${payload.type} "${payload.name}" (${savedId}) to SQLite. Click the link icon on its row or switch to Graph to connect it into a path.`,
            graphFocus: { source: savedId },
          });
        }
      }
    } finally {
      setSaving(false);
    }
  };

  const handleSubmitRelation = async (e: React.FormEvent) => {
    e.preventDefault();
    setRelationFormError(null);
    const cleanLabel = relLabelInput.trim();
    if (!relSourceInput || !relTargetInput || !cleanLabel) {
      setRelationFormError('Source node, target node, and predicate label are required.');
      return;
    }
    if (relSourceInput === relTargetInput) {
      setRelationFormError('Source and target nodes must be distinct entities.');
      return;
    }

    const existing = editingRelationId ? relations.find((r) => r.id === editingRelationId) : undefined;
    const payload: EvidenceRelation = {
      id: editingRelationId || `rel_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      source: relSourceInput,
      target: relTargetInput,
      label: cleanLabel,
      timestamp: existing?.timestamp || new Date().toISOString(),
      confidence: existing?.confidence ?? 0.95,
    };

    setSaving(true);
    try {
      const result = editingRelationId && onUpdateRelation
        ? await onUpdateRelation(payload)
        : await onAddRelation(payload);

      if (result && !result.ok) {
        setRelationFormError(result.error || 'Unable to save relation to SQLite.');
        return;
      }
      setShowRelationModal(false);
      const savedRel = result?.relation || payload;
      setUploadStatus({
        type: 'info',
        text: `${editingRelationId ? 'Updated' : 'Mapped'} directed edge ${savedRel.source} —[${savedRel.label}]→ ${savedRel.target} in SQLite. Source/Target path pickers & Indirect R⁺ updated.`,
        graphFocus: { source: savedRel.source, target: savedRel.target },
      });
    } finally {
      setSaving(false);
    }
  };

  // Export Case Snapshot (JSON or CSV)
  const activeCaseObj = cases.find((c) => c.id === activeCaseId) || {
    id: activeCaseId,
    title: 'Custom Forensics Case',
    description: '',
    incidentType: 'Digital Forensic Investigation',
    sampleLogs: '',
    entities,
    relations,
  };

  const visibleCases = cases.filter((c) => {
    const q = caseFilterQuery.trim().toLowerCase();
    if (!q) return true;
    return [c.id, c.title, c.incidentType, c.description].join(' ').toLowerCase().includes(q);
  });

  const handleExportCase = (format: 'json' | 'csv') => {
    if (onExportCaseSnapshot) {
      onExportCaseSnapshot(activeCaseObj, format);
      return;
    }
    const data = {
      title: activeCaseObj.title,
      export_timestamp: new Date().toISOString(),
      entities,
      relations,
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Case_${activeCaseId}_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Upload and parse CSV / JSON
  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = async (event) => {
      try {
        const text = String(event.target?.result || '');
        if (file.name.toLowerCase().endsWith('.json')) {
          const parsed = JSON.parse(text);
          const importedEntities = Array.isArray(parsed?.entities)
            ? parsed.entities
            : Array.isArray(parsed?.case?.entities)
            ? parsed.case.entities
            : null;
          const importedRelations = Array.isArray(parsed?.relations)
            ? parsed.relations
            : Array.isArray(parsed?.case?.relations)
            ? parsed.case.relations
            : null;
          const importedTitle =
            typeof parsed?.title === 'string'
              ? parsed.title
              : typeof parsed?.case?.title === 'string'
              ? parsed.case.title
              : undefined;

          if (!importedEntities || !importedRelations || !onImportCaseJson) {
            setUploadStatus({
              type: 'error',
              text: 'JSON file must contain "entities" and "relations" arrays.',
            });
            return;
          }

          const res = await onImportCaseJson({
            entities: importedEntities,
            relations: importedRelations,
            title: importedTitle,
          });
          if (res && !res.ok) {
            setUploadStatus({ type: 'error', text: res.error || 'Failed to import JSON into SQLite.' });
          } else {
            setUploadStatus({
              type: 'info',
              text:
                res?.message ||
                `Imported ${importedEntities.length} entities & ${importedRelations.length} relations from JSON into SQLite.`,
            });
          }
        } else {
          // CSV Parser (handles source,target,label rows with proper quoting and skips header rows)
          const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
          const parsedRows: Array<{ source: string; target: string; label: string }> = [];

          for (let i = 0; i < lines.length; i++) {
            const cols = parseCsvLine(lines[i]);
            if (cols.length < 3) continue;
            const c0 = cols[0].toLowerCase();
            const c1 = cols[1].toLowerCase();
            const c2 = cols[2].toLowerCase();
            if (
              i === 0 &&
              (c0 === 'source' || c0 === 'src' || c0 === 'from') &&
              (c1 === 'target' || c1 === 'dst' || c1 === 'to')
            ) {
              continue;
            }
            if (!cols[0] || !cols[1] || !cols[2] || (c0 === 'section' && c1 === 'record_id')) {
              continue;
            }
            parsedRows.push({
              source: cols[0],
              target: cols[1],
              label: cols[2],
            });
          }

          if (parsedRows.length === 0) {
            setUploadStatus({
              type: 'error',
              text: 'No valid "source,target,label" relation rows were found in the CSV file.',
            });
            return;
          }

          if (onImportCsvRelations) {
            const res = await onImportCsvRelations(parsedRows);
            if (res && !res.ok) {
              setUploadStatus({ type: 'error', text: res.error || 'Failed to persist CSV relations to SQLite.' });
            } else {
              setUploadStatus({
                type: 'info',
                text: res?.message || `Imported ${parsedRows.length} relations from CSV into SQLite.`,
              });
            }
          } else {
            for (const row of parsedRows) {
              await onAddRelation({
                id: `rel_csv_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
                source: row.source,
                target: row.target,
                label: row.label,
              });
            }
            setUploadStatus({
              type: 'info',
              text: `Successfully parsed ${parsedRows.length} relations from CSV.`,
            });
          }
        }
      } catch (err: any) {
        setUploadStatus({ type: 'error', text: `File parse error: ${err?.message || 'Invalid file format.'}` });
      }
    };
    reader.readAsText(file);
    if (e.target) e.target.value = '';
  };

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto p-5 sm:p-6 pb-24 sm:pb-24 space-y-6">
      {/* Case Studies Switcher Banner */}
      <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-indigo-400 font-medium">
            <FolderOpen className="w-3.5 h-3.5" />
            <span>Active Forensic Case File</span>
          </div>
          <h2 className="text-lg font-semibold tracking-tight text-white">
            {cases.find((c) => c.id === activeCaseId)?.title || 'Custom Evidence Case'}
          </h2>
          <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
            {cases.find((c) => c.id === activeCaseId)?.description}
          </p>
        </div>

        {/* Case Selector Tabs + Compact Filter + New Case Trigger */}
        <div className="flex flex-wrap items-center gap-2 self-start md:self-center max-w-full">
          {cases.length > 1 && (
            <div className="relative flex items-center h-9 w-40 bg-[#080C14] border border-[#1C2636] focus-within:border-indigo-500 rounded-lg">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={caseFilterQuery}
                onChange={(e) => setCaseFilterQuery(e.target.value)}
                placeholder="Filter cases..."
                aria-label="Filter case tabs"
                className="w-full h-full bg-transparent pl-8 pr-6 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
              />
              {caseFilterQuery && (
                <button
                  type="button"
                  onClick={() => setCaseFilterQuery('')}
                  aria-label="Clear case filter"
                  className="absolute right-2 text-slate-500 hover:text-slate-200"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
          )}
          <div className="inline-flex items-center gap-1 bg-[#080C14] p-1 rounded-lg border border-[#1C2636] overflow-x-auto max-w-full scrollbar-none">
            {visibleCases.length === 0 ? (
              <span className="px-2.5 py-1 text-[11px] text-slate-500 whitespace-nowrap">
                No matching cases
              </span>
            ) : (
              visibleCases.map((c) => (
                <button
                  key={c.id}
                  onClick={() => onSelectCase(c.id)}
                  title={`${c.title} (${c.id}) — ${c.entities.length} entities, ${c.relations.length} links`}
                  className={`h-7 px-3 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    activeCaseId === c.id
                      ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-[#121A29] border border-transparent'
                  }`}
                >
                  {c.title.split(':')[0]}
                </button>
              ))
            )}
          </div>
          {onOpenNewCase && (
            <button
              onClick={onOpenNewCase}
              className="flex items-center gap-1.5 h-9 px-3 rounded-lg bg-indigo-600/15 hover:bg-indigo-600/25 border border-indigo-500/40 text-indigo-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0"
              title="Create a new forensic case file"
            >
              <Plus className="w-3.5 h-3.5 text-indigo-400" />
              <span>New Case</span>
            </button>
          )}
        </div>
      </div>

      {/* Database Controls Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        {/* Entities / Relations segmented control */}
        <div className="inline-flex items-center h-9 bg-[#0D131F] p-1 rounded-lg border border-[#1C2636] self-start gap-0.5">
          <button
            onClick={() => setActiveTab('entities')}
            className={`flex items-center gap-2 h-7 px-3.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'entities'
                ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Database className="w-3.5 h-3.5 text-sky-400" />
            <span>Evidence Entities</span>
            <span className="font-mono tabular-nums text-[11px] text-slate-400">({entities.length})</span>
          </button>
          <button
            onClick={() => setActiveTab('relations')}
            className={`flex items-center gap-2 h-7 px-3.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'relations'
                ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Link className="w-3.5 h-3.5 text-violet-400" />
            <span>Relations Matrix Data</span>
            <span className="font-mono tabular-nums text-[11px] text-slate-400">({relations.length})</span>
          </button>
        </div>

        {/* Action Buttons: Add, Upload CSV/JSON, Export Case */}
        <div className="flex items-center gap-2 flex-wrap">
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileUpload}
            accept=".csv,.json,.txt,.log"
            className="hidden"
          />

          <button
            onClick={() => fileInputRef.current?.click()}
            className="flex items-center gap-1.5 h-9 bg-[#0D131F] hover:bg-[#141E30] text-slate-200 border border-[#1C2636] hover:border-[#29364D] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap"
            title="Upload CSV (source,target,label) or Case JSON"
          >
            <Upload className="w-3.5 h-3.5 text-slate-400" />
            <span>Import CSV/JSON</span>
          </button>

          <button
            onClick={() => handleExportCase('json')}
            className="flex items-center gap-1.5 h-9 bg-[#0D131F] hover:bg-[#141E30] text-slate-200 border border-[#1C2636] hover:border-[#29364D] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap"
            title="Export active case snapshot as structured JSON (includes metadata, entities, relations, and DSCT analysis context)"
          >
            <Download className="w-3.5 h-3.5 text-sky-400" />
            <span>Export JSON</span>
          </button>

          <button
            onClick={() => handleExportCase('csv')}
            className="flex items-center gap-1.5 h-9 bg-[#0D131F] hover:bg-[#141E30] text-slate-200 border border-[#1C2636] hover:border-[#29364D] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap"
            title="Export active case snapshot as spreadsheet-ready CSV (entities, relations, and multi-hop Warshall paths)"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
            <span>Export CSV</span>
          </button>

          {activeTab === 'entities' ? (
            <button
              onClick={() => openAddEntityModal('person')}
              className="flex items-center gap-1.5 h-9 bg-indigo-600 hover:bg-indigo-500 text-white px-3.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Evidence Item</span>
            </button>
          ) : (
            <button
              onClick={() => openAddRelationModal()}
              className="flex items-center gap-1.5 h-9 bg-indigo-600 hover:bg-indigo-500 text-white px-3.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Map New Relation</span>
            </button>
          )}
        </div>
      </div>

      {uploadStatus && (
        <div
          className={`px-4 py-3 rounded-lg text-xs flex flex-wrap items-center justify-between gap-2 border ${
            uploadStatus.type === 'error'
              ? 'bg-rose-950/40 border-rose-700/60 text-rose-200'
              : 'bg-[#10182B] border-indigo-500/40 text-indigo-200'
          }`}
        >
          <span className="flex-1 min-w-[200px]">{uploadStatus.text}</span>
          <div className="flex items-center gap-2 shrink-0">
            {uploadStatus.graphFocus && onViewPathOnGraph && (
              <button
                type="button"
                onClick={() =>
                  onViewPathOnGraph(uploadStatus.graphFocus!.source, uploadStatus.graphFocus!.target)
                }
                className="h-7 px-2.5 rounded-md bg-indigo-600 hover:bg-indigo-500 text-white text-[11px] font-medium transition-colors whitespace-nowrap"
              >
                {uploadStatus.graphFocus.target ? 'View Path on Graph →' : 'View on Graph →'}
              </button>
            )}
            <button onClick={() => setUploadStatus(null)} className="text-slate-400 hover:text-white px-1">
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Uniform-Height Filter and Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 bg-[#0D131F] p-3 rounded-xl border border-[#1C2636]">
        <div className="relative flex-1 min-w-[220px] h-9 flex items-center bg-[#080C14] border border-[#1C2636] focus-within:border-indigo-500 rounded-lg">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 pointer-events-none" />
          <input
            type="text"
            placeholder={activeTab === 'entities' ? 'Search by ID, name, or note...' : 'Search relations...'}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full h-full bg-transparent pl-8 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
          />
        </div>

        {activeTab === 'entities' && (
          <div className="inline-flex items-center h-9 gap-0.5 bg-[#080C14] p-1 rounded-lg border border-[#1C2636] overflow-x-auto max-w-full scrollbar-none">
            <button
              onClick={() => setFilterType('all')}
              className={`h-7 px-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                filterType === 'all'
                  ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              All Types
            </button>
            {(['person', 'device', 'file', 'account', 'event', 'ip'] as EntityType[]).map((t) => (
              <button
                key={t}
                onClick={() => setFilterType(t)}
                className={`h-7 px-2.5 text-xs font-medium capitalize rounded-md transition-colors whitespace-nowrap ${
                  filterType === t
                    ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Entities Table */}
      {activeTab === 'entities' && (
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0A0F19] text-slate-400 font-medium border-b border-[#1C2636]">
                <tr>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Entity Identifier</th>
                  <th className="px-4 py-3">Display Name</th>
                  <th className="px-4 py-3">Forensic Description</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#162032] text-slate-300">
                {filteredEntities.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-10 text-slate-500">
                      No entities matching current filter criteria.
                    </td>
                  </tr>
                ) : (
                  filteredEntities.map((e) => (
                    <tr key={e.id} className="hover:bg-[#121A29]/70 transition-colors">
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className="capitalize font-mono text-[11px] text-slate-300">{e.type}</span>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-cyan-400 font-medium whitespace-nowrap">
                        {e.id}
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-100">{e.name}</td>
                      <td className="px-4 py-3 text-slate-400 max-w-md truncate">
                        {e.description || '—'}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {entities.length > 1 && (
                            <button
                              onClick={() => openAddRelationModal(e.id)}
                              className="text-slate-400 hover:text-cyan-300 px-2 py-1 rounded-md hover:bg-[#162033] transition-colors inline-flex items-center gap-1 text-[11px] font-medium"
                              title={`Connect directed path from or to ${e.name}`}
                              aria-label={`Connect path for ${e.id}`}
                            >
                              <Link className="w-3.5 h-3.5" />
                              <span className="hidden sm:inline">Connect</span>
                            </button>
                          )}
                          {onUpdateEntity && (
                            <button
                              onClick={() => openEditEntityModal(e)}
                              className="text-slate-500 hover:text-indigo-300 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                              title="Edit entity details"
                              aria-label={`Edit entity ${e.id}`}
                            >
                              <Pencil className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            onClick={() => void onDeleteEntity(e.id)}
                            className="text-slate-500 hover:text-rose-400 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                            title="Delete entity and related edges"
                            aria-label={`Delete entity ${e.id}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Relations Table */}
      {activeTab === 'relations' && (
        <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0A0F19] text-slate-400 font-medium border-b border-[#1C2636]">
                <tr>
                  <th className="px-4 py-3">Source Node (u)</th>
                  <th className="px-4 py-3 text-center">Relation Predicate (R)</th>
                  <th className="px-4 py-3">Target Node (v)</th>
                  <th className="px-4 py-3">DSCT Relation Tuple (u, v)</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#162032] text-slate-300">
                {filteredRelations.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-10 text-slate-500">
                      No relations mapped yet.
                    </td>
                  </tr>
                ) : (
                  filteredRelations.map((r) => (
                    <tr key={r.id} className="hover:bg-[#121A29]/70 transition-colors">
                      <td className="px-4 py-3 font-medium text-slate-100">
                        {entities.find((e) => e.id === r.source)?.name || r.source}
                        <span className="ml-2 font-mono tabular-nums text-[11px] text-slate-500">
                          {r.source}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-center">
                        <span className="font-mono text-violet-300">{r.label}</span>
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-100">
                        {entities.find((e) => e.id === r.target)?.name || r.target}
                        <span className="ml-2 font-mono tabular-nums text-[11px] text-slate-500">
                          {r.target}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        ({r.source}, {r.target}) ∈ R
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {onUpdateRelation && (
                            <button
                              onClick={() => openEditRelationModal(r)}
                              className="text-slate-500 hover:text-indigo-300 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                              title="Edit relation predicate or endpoints"
                              aria-label={`Edit relation ${r.id}`}
                            >
                              <Pencil className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            onClick={() => void onDeleteRelation(r.id)}
                            className="text-slate-500 hover:text-rose-400 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                            title="Delete relation"
                            aria-label={`Delete relation ${r.id}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add / Edit Entity Modal */}
      {showEntityModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-lg w-full max-h-[90vh] overflow-y-auto shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">
                {editingEntityId ? 'Edit Evidence Entity' : 'Add New Evidence Entity'}
              </h3>
              <button onClick={() => setShowEntityModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            {entityFormError && (
              <div className="px-3 py-2 rounded-lg bg-rose-950/45 border border-rose-700/60 text-xs text-rose-200 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{entityFormError}</span>
              </div>
            )}

            <form onSubmit={handleSubmitEntity} className="space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Set Classification (DSCT Type)</label>
                <select
                  value={entityTypeInput}
                  onChange={(e) => {
                    const nextType = e.target.value as EntityType;
                    setEntityTypeInput(nextType);
                    if (!editingEntityId) {
                      setLinkPredicate(PREDICATE_PRESETS_BY_TYPE[nextType][0] || 'accessed');
                    }
                  }}
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="person">Person (Suspect, Victim, Admin)</option>
                  <option value="device">Device (Laptop, Phone, Server)</option>
                  <option value="file">File (Script, Malware, Database)</option>
                  <option value="account">Account (Domain, Cloud, Email, Wallet)</option>
                  <option value="event">Event (Login, Exfiltration, Alert)</option>
                  <option value="ip">IP Address (Internal Subnet, C2, Proxy)</option>
                </select>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-medium mb-1.5">Unique Identifier (ID)</label>
                  <input
                    type="text"
                    placeholder={entityTypeInput === 'device' ? 'e.g., Laptop_02' : 'e.g., Person_C'}
                    value={entityIdInput}
                    onChange={(e) => setEntityIdInput(e.target.value)}
                    disabled={Boolean(editingEntityId)}
                    required
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 disabled:opacity-60 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-slate-300 font-medium mb-1.5">Display Name</label>
                  <input
                    type="text"
                    placeholder={entityTypeInput === 'device' ? 'e.g., Workstation FIN-02' : 'e.g., Person C (Charlie)'}
                    value={entityNameInput}
                    onChange={(e) => setEntityNameInput(e.target.value)}
                    required
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Investigation Notes</label>
                <textarea
                  placeholder="Forensic details, timestamps, observed behaviors..."
                  value={entityDescInput}
                  onChange={(e) => setEntityDescInput(e.target.value)}
                  rows={2}
                  className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                />
              </div>

              {/* Optional Immediate Directed Path Link (Atomic SQLite Write) */}
              {!editingEntityId && entities.length > 0 && (
                <div className="rounded-lg border border-[#1C2636] bg-[#080C14] p-3 space-y-2.5">
                  <label className="flex items-center justify-between gap-2 cursor-pointer select-none">
                    <span className="flex items-center gap-2 font-medium text-indigo-200">
                      <Link className="w-3.5 h-3.5 text-indigo-400" />
                      <span>Connect into a directed path right away</span>
                    </span>
                    <input
                      type="checkbox"
                      checked={linkOnCreate}
                      onChange={(e) => setLinkOnCreate(e.target.checked)}
                      className="rounded border-slate-600 bg-[#0D131F] text-indigo-500 focus:ring-indigo-500"
                    />
                  </label>

                  {linkOnCreate && (
                    <div className="space-y-2.5 pt-2 border-t border-[#162032]">
                      <div className="grid grid-cols-2 gap-1.5">
                        <button
                          type="button"
                          onClick={() => setLinkDirection('outgoing')}
                          className={`h-8 px-2 rounded-md text-[11px] font-medium border transition-colors ${
                            linkDirection === 'outgoing'
                              ? 'bg-[#1A2438] border-indigo-500/60 text-white'
                              : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          New {entityTypeInput} → Existing
                        </button>
                        <button
                          type="button"
                          onClick={() => setLinkDirection('incoming')}
                          className={`h-8 px-2 rounded-md text-[11px] font-medium border transition-colors ${
                            linkDirection === 'incoming'
                              ? 'bg-[#1A2438] border-indigo-500/60 text-white'
                              : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          Existing → New {entityTypeInput}
                        </button>
                      </div>

                      <div>
                        <label className="block text-slate-400 mb-1">
                          {linkDirection === 'outgoing' ? 'Target Existing Entity (v)' : 'Source Existing Entity (u)'}
                        </label>
                        <select
                          value={linkPeerId}
                          onChange={(e) => setLinkPeerId(e.target.value)}
                          className="w-full h-9 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                        >
                          <option value="">Select existing entity...</option>
                          {entities.map((ent) => (
                            <option key={ent.id} value={ent.id}>
                              {ent.name} ({ent.id}) [{ent.type}]
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label className="block text-slate-400 mb-1">Relation Predicate (R)</label>
                        <input
                          type="text"
                          value={linkPredicate}
                          onChange={(e) => setLinkPredicate(e.target.value)}
                          placeholder="e.g., owns, operates, accessed, connected_to"
                          className="w-full h-9 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                        />
                        <div className="flex flex-wrap gap-1 mt-1.5">
                          {(PREDICATE_PRESETS_BY_TYPE[entityTypeInput] || PREDICATE_PRESETS_BY_TYPE.person).map((preset) => (
                            <button
                              key={preset}
                              type="button"
                              onClick={() => setLinkPredicate(preset)}
                              className={`px-2 py-0.5 rounded font-mono text-[10px] border transition-colors ${
                                linkPredicate === preset
                                  ? 'bg-indigo-600/25 border-indigo-500/60 text-indigo-200'
                                  : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              {preset}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowEntityModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white font-medium transition-colors"
                >
                  {saving
                    ? 'Saving...'
                    : editingEntityId
                    ? 'Update Entity'
                    : linkOnCreate && linkPeerId
                    ? 'Save Entity & Connect Path'
                    : 'Save Entity'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Relation Modal */}
      {showRelationModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">
                {editingRelationId ? 'Edit Evidence Relation' : 'Map Evidence Relation'}
              </h3>
              <button onClick={() => setShowRelationModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            {relationFormError && (
              <div className="px-3 py-2 rounded-lg bg-rose-950/45 border border-rose-700/60 text-xs text-rose-200 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{relationFormError}</span>
              </div>
            )}

            <form onSubmit={handleSubmitRelation} className="space-y-3.5 text-xs">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-slate-300 font-medium">Source Entity (u)</label>
                  {(relSourceInput || relTargetInput) && (
                    <button
                      type="button"
                      onClick={() => {
                        const prevSrc = relSourceInput;
                        setRelSourceInput(relTargetInput);
                        setRelTargetInput(prevSrc);
                      }}
                      className="text-[11px] font-medium text-indigo-300 hover:text-indigo-200"
                    >
                      Swap u ↔ v
                    </button>
                  )}
                </div>
                <select
                  value={relSourceInput}
                  onChange={(e) => setRelSourceInput(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Source Node...</option>
                  {entities.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.name} ({e.id}) [{e.type}]
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Relation Predicate Label</label>
                <input
                  type="text"
                  placeholder="e.g., owns, contains, accessed, exfiltrated_to, connected_to"
                  value={relLabelInput}
                  onChange={(e) => setRelLabelInput(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                />
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {(
                    PREDICATE_PRESETS_BY_TYPE[
                      entities.find((e) => e.id === relSourceInput)?.type || 'person'
                    ] || PREDICATE_PRESETS_BY_TYPE.person
                  ).map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setRelLabelInput(preset)}
                      className={`px-2 py-0.5 rounded font-mono text-[10px] border transition-colors ${
                        relLabelInput === preset
                          ? 'bg-indigo-600/25 border-indigo-500/60 text-indigo-200'
                          : 'bg-[#080C14] border-[#1C2636] text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Target Entity (v)</label>
                <select
                  value={relTargetInput}
                  onChange={(e) => setRelTargetInput(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Target Node...</option>
                  {entities
                    .filter((e) => e.id !== relSourceInput)
                    .map((e) => (
                      <option key={e.id} value={e.id}>
                        {e.name} ({e.id}) [{e.type}]
                      </option>
                    ))}
                </select>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowRelationModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white font-medium transition-colors"
                >
                  {saving ? 'Saving...' : editingRelationId ? 'Update Relation' : 'Establish Relation'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
