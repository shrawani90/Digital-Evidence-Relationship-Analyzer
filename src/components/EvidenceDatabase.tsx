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
  Search,
  Database,
  Link,
  FolderOpen,
  Upload,
  Download,
  FileSpreadsheet,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';

interface EvidenceDatabaseProps {
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  cases: CaseStudy[];
  activeCaseId: string;
  onSelectCase: (caseId: string) => void;
  onAddEntity: (entity: EvidenceEntity) => void;
  onDeleteEntity: (id: string) => void;
  onAddRelation: (relation: EvidenceRelation) => void;
  onDeleteRelation: (id: string) => void;
  onImportCaseJson?: (importedCase: { entities: EvidenceEntity[]; relations: EvidenceRelation[]; title?: string }) => void;
  onOpenNewCase?: () => void;
  onExportCaseSnapshot?: (caseStudy: CaseStudy, format: 'json' | 'csv') => void;
}

export const EvidenceDatabase: React.FC<EvidenceDatabaseProps> = ({
  entities,
  relations,
  cases,
  activeCaseId,
  onSelectCase,
  onAddEntity,
  onDeleteEntity,
  onAddRelation,
  onDeleteRelation,
  onImportCaseJson,
  onOpenNewCase,
  onExportCaseSnapshot,
}) => {
  const [activeTab, setActiveTab] = useState<'entities' | 'relations'>('entities');
  const [searchQuery, setSearchQuery] = useState('');
  const [caseFilterQuery, setCaseFilterQuery] = useState('');
  const [filterType, setFilterType] = useState<string>('all');
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);

  // Modals
  const [showAddEntityModal, setShowAddEntityModal] = useState(false);
  const [showAddRelationModal, setShowAddRelationModal] = useState(false);

  // New Entity Form State
  const [newEntityId, setNewEntityId] = useState('');
  const [newEntityName, setNewEntityName] = useState('');
  const [newEntityType, setNewEntityType] = useState<EntityType>('person');
  const [newEntityDesc, setNewEntityDesc] = useState('');

  // New Relation Form State
  const [newRelSource, setNewRelSource] = useState('');
  const [newRelTarget, setNewRelTarget] = useState('');
  const [newRelLabel, setNewRelLabel] = useState('accessed');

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

  const handleCreateEntity = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEntityId.trim() || !newEntityName.trim()) return;

    onAddEntity({
      id: newEntityId.trim().replace(/\s+/g, '_'),
      name: newEntityName.trim(),
      type: newEntityType,
      description: newEntityDesc.trim() || undefined,
    });

    setNewEntityId('');
    setNewEntityName('');
    setNewEntityDesc('');
    setShowAddEntityModal(false);
  };

  const handleCreateRelation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRelSource || !newRelTarget || !newRelLabel.trim()) return;

    onAddRelation({
      id: `rel_${Date.now()}`,
      source: newRelSource,
      target: newRelTarget,
      label: newRelLabel.trim(),
    });

    setNewRelSource('');
    setNewRelTarget('');
    setNewRelLabel('accessed');
    setShowAddRelationModal(false);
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
    reader.onload = (event) => {
      try {
        const text = event.target?.result as string;
        if (file.name.endsWith('.json')) {
          const parsed = JSON.parse(text);
          if (parsed.entities && parsed.relations && onImportCaseJson) {
            onImportCaseJson(parsed);
            setUploadStatus(`Imported ${parsed.entities.length} entities & ${parsed.relations.length} relations from JSON`);
          }
        } else {
          // CSV Parser (handles lines like: source,target,relation or id,name,type,description)
          const lines = text.split('\n').filter((l) => l.trim().length > 0);
          let addedEntities = 0;
          let addedRelations = 0;

          for (const line of lines) {
            const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
            if (cols.length >= 3) {
              // Relation row: source, target, label
              onAddRelation({
                id: `rel_csv_${Date.now()}_${Math.random()}`,
                source: cols[0],
                target: cols[1],
                label: cols[2],
              });
              addedRelations++;
            }
          }
          setUploadStatus(`Successfully parsed ${addedRelations} relations from CSV`);
        }
      } catch (err: any) {
        setUploadStatus(`File parse error: ${err.message}`);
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
          {cases.length > 2 && (
            <div className="relative flex items-center h-9 w-40 bg-[#080C14] border border-[#1C2636] focus-within:border-indigo-500 rounded-lg">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={caseFilterQuery}
                onChange={(e) => setCaseFilterQuery(e.target.value)}
                placeholder="Filter cases..."
                aria-label="Filter case tabs"
                className="w-full h-full bg-transparent pl-8 pr-2.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
              />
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
              onClick={() => setShowAddEntityModal(true)}
              className="flex items-center gap-1.5 h-9 bg-indigo-600 hover:bg-indigo-500 text-white px-3.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Evidence Item</span>
            </button>
          ) : (
            <button
              onClick={() => setShowAddRelationModal(true)}
              className="flex items-center gap-1.5 h-9 bg-indigo-600 hover:bg-indigo-500 text-white px-3.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Map New Relation</span>
            </button>
          )}
        </div>
      </div>

      {uploadStatus && (
        <div className="px-4 py-3 bg-[#10182B] border border-indigo-500/40 rounded-lg text-xs text-indigo-200 flex items-center justify-between">
          <span>{uploadStatus}</span>
          <button onClick={() => setUploadStatus(null)} className="text-slate-400 hover:text-white">
            ✕
          </button>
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
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={() => onDeleteEntity(e.id)}
                          className="text-slate-500 hover:text-rose-400 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                          title="Delete entity and related edges"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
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
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={() => onDeleteRelation(r.id)}
                          className="text-slate-500 hover:text-rose-400 p-1.5 rounded-md hover:bg-[#162033] transition-colors"
                          title="Delete relation"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Add Entity Modal */}
      {showAddEntityModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">Add New Evidence Entity</h3>
              <button onClick={() => setShowAddEntityModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={handleCreateEntity} className="space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Set Classification (DSCT Type)</label>
                <select
                  value={newEntityType}
                  onChange={(e) => setNewEntityType(e.target.value as EntityType)}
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

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Unique Identifier (ID)</label>
                <input
                  type="text"
                  placeholder="e.g., Person_C, Laptop_02, File_Payload"
                  value={newEntityId}
                  onChange={(e) => setNewEntityId(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Display Name</label>
                <input
                  type="text"
                  placeholder="e.g., Person C (Charlie - Analyst)"
                  value={newEntityName}
                  onChange={(e) => setNewEntityName(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Investigation Notes</label>
                <textarea
                  placeholder="Forensic details, timestamps, observed behaviors..."
                  value={newEntityDesc}
                  onChange={(e) => setNewEntityDesc(e.target.value)}
                  rows={2}
                  className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 py-2 text-slate-200 focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowAddEntityModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-medium transition-colors"
                >
                  Save Entity
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Relation Modal */}
      {showAddRelationModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">Map Evidence Relation</h3>
              <button onClick={() => setShowAddRelationModal(false)} className="text-slate-400 hover:text-white">✕</button>
            </div>

            <form onSubmit={handleCreateRelation} className="space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Source Entity (u)</label>
                <select
                  value={newRelSource}
                  onChange={(e) => setNewRelSource(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Source Node...</option>
                  {entities.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.name} ({e.id})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Relation Predicate Label</label>
                <input
                  type="text"
                  placeholder="e.g., owns, contains, accessed, logged_from, uses, triggered"
                  value={newRelLabel}
                  onChange={(e) => setNewRelLabel(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Target Entity (v)</label>
                <select
                  value={newRelTarget}
                  onChange={(e) => setNewRelTarget(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Target Node...</option>
                  {entities
                    .filter((e) => e.id !== newRelSource)
                    .map((e) => (
                      <option key={e.id} value={e.id}>
                        {e.name} ({e.id})
                      </option>
                    ))}
                </select>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowAddRelationModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-medium transition-colors"
                >
                  Establish Relation
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
