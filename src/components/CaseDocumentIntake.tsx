import React, { useState, useRef, useMemo } from 'react';
import {
  CaseDocumentScanResult,
  EntityType,
  EvidenceEntity,
  EvidenceRelation,
  ScannedDsctPreview,
  User,
} from '../types';
import {
  ACCEPTED_CASE_FILE_EXTENSIONS,
  MAX_CLIENT_FILE_BYTES,
  SAMPLE_OFFICIAL_CASE_DOCUMENT,
  formatFileSize,
  readFileAsBase64,
  scanCaseDocumentOnServer,
} from '../services/caseIntakeService';
import {
  Upload,
  FileText,
  Image as ImageIcon,
  FileSpreadsheet,
  ScanSearch,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  Info,
  Loader2,
  X,
  Plus,
  ArrowRight,
  GitBranch,
  Lock,
  KeyRound,
  UserCheck,
  Clock,
  Sparkles,
  RotateCcw,
} from 'lucide-react';

export interface IntakeCasePayload {
  title: string;
  incidentType: string;
  description: string;
  sampleLogs: string;
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
}

interface CaseDocumentIntakeProps {
  currentUser: User;
  onCreateCase: (payload: IntakeCasePayload) => Promise<{ ok: boolean; error?: string }>;
  onQuickSwitchToInvestigator?: () => Promise<void>;
  onOpenAuth?: () => void;
  onCancel?: () => void;
}

interface ReviewEntityRow extends EvidenceEntity {
  included: boolean;
}

interface ReviewRelationRow extends EvidenceRelation {
  included: boolean;
}

const ENTITY_TYPES: EntityType[] = ['person', 'device', 'file', 'account', 'event', 'ip'];

function getFileIcon(mimeType: string, name: string) {
  const lower = name.toLowerCase();
  if (mimeType.startsWith('image/') || /\.(png|jpe?g|webp|gif)$/.test(lower)) {
    return ImageIcon;
  }
  if (lower.endsWith('.csv') || lower.endsWith('.json')) {
    return FileSpreadsheet;
  }
  return FileText;
}

export const CaseDocumentIntake: React.FC<CaseDocumentIntakeProps> = ({
  currentUser,
  onCreateCase,
  onQuickSwitchToInvestigator,
  onOpenAuth,
  onCancel,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Stage 1: Upload / Written Document state
  const [selectedFile, setSelectedFile] = useState<{
    name: string;
    mimeType: string;
    size: number;
    base64: string;
    previewUrl: string | null;
  } | null>(null);
  const [writtenText, setWrittenText] = useState('');
  const [isDragging, setIsDragging] = useState(false);

  // Scanning state
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  // Stage 2: Review & Verify state
  const [scanResult, setScanResult] = useState<CaseDocumentScanResult | null>(null);
  const [dsctPreview, setDsctPreview] = useState<ScannedDsctPreview | null>(null);
  const [reviewTitle, setReviewTitle] = useState('');
  const [reviewIncidentType, setReviewIncidentType] = useState('');
  const [reviewDescription, setReviewDescription] = useState('');
  const [reviewLogs, setReviewLogs] = useState('');
  const [reviewEntities, setReviewEntities] = useState<ReviewEntityRow[]>([]);
  const [reviewRelations, setReviewRelations] = useState<ReviewRelationRow[]>([]);
  const [showTimeline, setShowTimeline] = useState(false);

  // Inline add entity / add link inputs inside review screen
  const [newEntName, setNewEntName] = useState('');
  const [newEntType, setNewEntType] = useState<EntityType>('device');
  const [newRelSource, setNewRelSource] = useState('');
  const [newRelLabel, setNewRelLabel] = useState('connected_to');
  const [newRelTarget, setNewRelTarget] = useState('');

  // Final commit state
  const [isCreating, setIsCreating] = useState(false);
  const [isSwitchingRole, setIsSwitchingRole] = useState(false);
  const [commitError, setCommitError] = useState<string | null>(null);

  const canCreateCase = currentUser.role === 'admin' || currentUser.role === 'investigator';
  const stage: 1 | 2 = scanResult ? 2 : 1;

  const activeEntities = useMemo(
    () => reviewEntities.filter((e) => e.included),
    [reviewEntities]
  );

  const activeEntityIdSet = useMemo(
    () => new Set(activeEntities.map((e) => e.id)),
    [activeEntities]
  );

  const activeRelations = useMemo(
    () =>
      reviewRelations.filter(
        (r) => r.included && activeEntityIdSet.has(r.source) && activeEntityIdSet.has(r.target)
      ),
    [reviewRelations, activeEntityIdSet]
  );

  const handleFilePicked = async (file: File | null | undefined) => {
    if (!file) return;
    setScanError(null);
    if (file.size > MAX_CLIENT_FILE_BYTES) {
      setScanError(`"${file.name}" is ${formatFileSize(file.size)}, which exceeds the 10 MB upload limit.`);
      return;
    }

    try {
      const base64 = await readFileAsBase64(file);
      const isImage = file.type.startsWith('image/') || /\.(png|jpe?g|webp|gif)$/i.test(file.name);
      const previewUrl = isImage ? `data:${file.type || 'image/png'};base64,${base64}` : null;
      setSelectedFile({
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        size: file.size,
        base64,
        previewUrl,
      });
    } catch (err: any) {
      setScanError(err?.message || 'Unable to read selected file.');
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    void handleFilePicked(file);
  };

  const handleRunScan = async () => {
    setScanError(null);
    setCommitError(null);

    if (!selectedFile && writtenText.trim().length < 20) {
      setScanError(
        'Upload a PDF, document, or image—or paste at least 20 characters of case history—to begin scanning.'
      );
      return;
    }

    setIsScanning(true);
    try {
      const res = await scanCaseDocumentOnServer({
        writtenText: writtenText.trim() || undefined,
        file: selectedFile
          ? {
              name: selectedFile.name,
              mimeType: selectedFile.mimeType,
              base64: selectedFile.base64,
            }
          : undefined,
      });

      if (res.status !== 'success' || !res.scan) {
        setScanError(res.error?.message || 'Unable to scan the uploaded case document.');
        return;
      }

      const scanned = res.scan;
      setScanResult(scanned);
      setDsctPreview(res.dsctPreview || null);
      setReviewTitle(scanned.title);
      setReviewIncidentType(scanned.incidentType);
      setReviewDescription(scanned.description);
      setReviewLogs(scanned.sampleLogs || '');
      setReviewEntities(scanned.entities.map((e) => ({ ...e, included: true })));
      setReviewRelations(scanned.relations.map((r) => ({ ...r, included: true })));
      if (scanned.entities.length >= 2) {
        setNewRelSource(scanned.entities[0].id);
        setNewRelTarget(scanned.entities[1].id);
      }
    } finally {
      setIsScanning(false);
    }
  };

  const handleAddManualEntity = () => {
    const cleanName = newEntName.trim();
    if (!cleanName) return;
    const baseId =
      cleanName
        .replace(/[^A-Za-z0-9_-]+/g, '_')
        .replace(/^_+|_+$/g, '')
        .slice(0, 36) || `Entity_${reviewEntities.length + 1}`;
    let id = baseId;
    let suffix = 2;
    const existing = new Set(reviewEntities.map((e) => e.id));
    while (existing.has(id)) {
      id = `${baseId.slice(0, 30)}_${suffix++}`;
    }
    setReviewEntities((prev) => [
      ...prev,
      {
        id,
        name: cleanName.slice(0, 120),
        type: newEntType,
        description: 'Added during investigator verification check.',
        timestamp: new Date().toISOString(),
        included: true,
      },
    ]);
    setNewEntName('');
    if (!newRelSource) setNewRelSource(id);
    else if (!newRelTarget) setNewRelTarget(id);
  };

  const handleAddManualRelation = () => {
    const label = newRelLabel
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_ -]+/g, '')
      .replace(/\s+/g, '_')
      .slice(0, 48);
    if (!newRelSource || !newRelTarget || !label) return;
    setReviewRelations((prev) => [
      ...prev,
      {
        id: `rel_verify_${Date.now()}_${prev.length + 1}`,
        source: newRelSource,
        target: newRelTarget,
        label,
        confidence: 0.9,
        timestamp: new Date().toISOString(),
        included: true,
      },
    ]);
  };

  const handleCommitCase = async () => {
    setCommitError(null);
    const cleanTitle = reviewTitle.trim();
    const cleanType = reviewIncidentType.trim();

    if (cleanTitle.length < 3 || cleanTitle.length > 120) {
      setCommitError('Case title must be between 3 and 120 characters.');
      return;
    }
    if (cleanType.length < 2 || cleanType.length > 100) {
      setCommitError('Incident classification must be between 2 and 100 characters.');
      return;
    }
    if (activeEntities.length === 0) {
      setCommitError('Select or add at least 1 evidence entity before building the graph.');
      return;
    }

    setIsCreating(true);
    try {
      const payload: IntakeCasePayload = {
        title: cleanTitle,
        incidentType: cleanType,
        description:
          reviewDescription.trim().slice(0, 990) ||
          'Forensic case constructed from uploaded official case document.',
        sampleLogs: reviewLogs.trim().slice(0, 19800),
        entities: activeEntities.map(({ included: _inc, ...ent }) => ent),
        relations: activeRelations.map(({ included: _inc, ...rel }) => rel),
      };

      const res = await onCreateCase(payload);
      if (!res.ok) {
        setCommitError(res.error || 'Could not create forensic case file.');
      }
    } finally {
      setIsCreating(false);
    }
  };

  const SelectedFileIcon = selectedFile ? getFileIcon(selectedFile.mimeType, selectedFile.name) : FileText;

  return (
    <div className="space-y-5">
      {/* Clean 3-Step Pipeline Indicator */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#1C2636] text-xs">
        <div className="flex flex-wrap items-center gap-2 sm:gap-3">
          <div className={`flex items-center gap-1.5 font-medium ${stage === 1 ? 'text-white' : 'text-emerald-400'}`}>
            <span
              className={`w-5 h-5 rounded-md flex items-center justify-center font-mono text-[11px] border ${
                stage === 1
                  ? 'bg-indigo-600 text-white border-indigo-500'
                  : 'bg-emerald-950/70 text-emerald-300 border-emerald-700/70'
              }`}
            >
              {stage > 1 ? '✓' : '1'}
            </span>
            <span>Upload or Paste Document</span>
          </div>
          <span className="text-slate-600">/</span>
          <div className={`flex items-center gap-1.5 font-medium ${stage === 2 ? 'text-white' : 'text-slate-500'}`}>
            <span
              className={`w-5 h-5 rounded-md flex items-center justify-center font-mono text-[11px] border ${
                stage === 2
                  ? 'bg-indigo-600 text-white border-indigo-500'
                  : 'bg-[#080C14] text-slate-500 border-[#1C2636]'
              }`}
            >
              2
            </span>
            <span>Scan, Check &amp; Refine</span>
          </div>
          <span className="text-slate-600">/</span>
          <div className="flex items-center gap-1.5 font-medium text-slate-500">
            <span className="w-5 h-5 rounded-md flex items-center justify-center font-mono text-[11px] border bg-[#080C14] text-slate-500 border-[#1C2636]">
              3
            </span>
            <span>Build Evidence Graph</span>
          </div>
        </div>

        {stage === 2 && (
          <button
            type="button"
            onClick={() => {
              setScanResult(null);
              setDsctPreview(null);
              setCommitError(null);
            }}
            className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Change Document</span>
          </button>
        )}
      </div>

      {!scanResult ? (
        <div className="space-y-5">
          {scanError && (
            <div className="bg-rose-950/40 border border-rose-800/70 rounded-xl px-4 py-3 flex items-start gap-2.5 text-xs text-rose-200">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span className="leading-relaxed">{scanError}</span>
            </div>
          )}

          {/* Drag-and-Drop File Upload Zone */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-medium text-slate-200">
                Upload Official Case File (PDF, Document, Image, or Log)
              </label>
              <span className="text-[11px] text-slate-400">
                PDF · DOCX · ODT · PNG / JPG / WEBP · TXT / MD / CSV / JSON · Max 10 MB
              </span>
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept={ACCEPTED_CASE_FILE_EXTENSIONS}
              onChange={(e) => {
                void handleFilePicked(e.target.files?.[0]);
                e.target.value = '';
              }}
              className="hidden"
            />

            {selectedFile ? (
              <div className="p-4 rounded-xl bg-[#080C14] border border-indigo-500/60 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  {selectedFile.previewUrl ? (
                    <img
                      src={selectedFile.previewUrl}
                      alt={selectedFile.name}
                      className="w-14 h-14 rounded-lg object-cover border border-[#1C2636] shrink-0 bg-[#0D131F]"
                    />
                  ) : (
                    <div className="w-12 h-12 rounded-lg bg-indigo-950/60 border border-indigo-800/60 flex items-center justify-center text-indigo-300 shrink-0">
                      <SelectedFileIcon className="w-5 h-5" />
                    </div>
                  )}
                  <div className="min-w-0 space-y-0.5">
                    <div className="text-xs font-semibold text-white truncate" title={selectedFile.name}>
                      {selectedFile.name}
                    </div>
                    <div className="text-[11px] font-mono tabular-nums text-slate-400">
                      {formatFileSize(selectedFile.size)} · {selectedFile.mimeType || 'Document'}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => fileInputRef.current?.click()}
                    className="h-8 px-3 rounded-lg bg-[#121A29] hover:bg-[#192438] border border-[#243247] text-xs text-slate-200 transition-colors whitespace-nowrap"
                  >
                    Replace
                  </button>
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => setSelectedFile(null)}
                    className="p-1.5 text-slate-400 hover:text-rose-300 rounded-lg hover:bg-rose-950/40 transition-colors"
                    aria-label="Remove uploaded file"
                    title="Remove uploaded file"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ) : (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                onClick={() => !isScanning && fileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                className={`cursor-pointer rounded-xl border border-dashed p-6 text-center transition-colors ${
                  isDragging
                    ? 'bg-indigo-950/35 border-indigo-400'
                    : 'bg-[#080C14] border-[#26344B] hover:border-indigo-500/70 hover:bg-[#0B1220]'
                }`}
              >
                <div className="w-10 h-10 rounded-xl bg-[#121A29] border border-[#243247] flex items-center justify-center text-indigo-400 mx-auto mb-2.5">
                  <Upload className="w-5 h-5" />
                </div>
                <p className="text-xs font-semibold text-white">
                  Drop an official case PDF, Word document, screenshot/scan, or log file here
                </p>
                <p className="text-[11px] text-slate-400 mt-1">
                  Or click to browse files from your device. You can also combine a file with written case notes below.
                </p>
              </div>
            )}
          </div>

          {/* Full Written Case History / Official Issue Document Text Area */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-medium text-slate-200">
                Full Written Case History / Official Issue Document
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={isScanning}
                  onClick={() => {
                    setWrittenText(SAMPLE_OFFICIAL_CASE_DOCUMENT);
                    setScanError(null);
                  }}
                  className="text-[11px] font-medium text-indigo-300 hover:text-indigo-200 underline underline-offset-2 transition-colors whitespace-nowrap"
                >
                  Load Sample Official Report
                </button>
                {writtenText.trim() && (
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => setWrittenText('')}
                    className="text-[11px] text-slate-400 hover:text-slate-200 transition-colors whitespace-nowrap"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>
            <textarea
              rows={8}
              maxLength={120000}
              disabled={isScanning}
              value={writtenText}
              onChange={(e) => setWrittenText(e.target.value)}
              placeholder="Paste the complete written case history, official incident report, CERT/FIR narrative, timeline of events, suspect/device details, and raw log excerpts here..."
              className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-xl px-3.5 py-3 text-xs text-slate-200 placeholder-slate-500 leading-relaxed outline-none resize-y disabled:opacity-50 font-mono"
            />
            <div className="flex items-center justify-between text-[11px] text-slate-500">
              <span>
                Scanner automatically extracts entities, directed links, timeline events, verification checks, and raw IOC logs.
              </span>
              <span className="font-mono tabular-nums shrink-0">
                {writtenText.length.toLocaleString()} / 120,000
              </span>
            </div>
          </div>

          {/* Stage 1 Footer Actions */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-[#1C2636]">
            <div className="text-[11px] text-slate-400">
              {selectedFile && writtenText.trim()
                ? `Ready to scan "${selectedFile.name}" + ${writtenText.trim().length.toLocaleString()} chars of written case history`
                : selectedFile
                ? `Ready to scan "${selectedFile.name}" (${formatFileSize(selectedFile.size)})`
                : writtenText.trim().length >= 20
                ? `Ready to scan ${writtenText.trim().length.toLocaleString()} chars of written case report`
                : 'Attach a document/image or paste a case history to run the forensic scanner'}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {onCancel && (
                <button
                  type="button"
                  disabled={isScanning}
                  onClick={onCancel}
                  className="h-9 px-4 bg-[#121A29] hover:bg-[#192438] text-slate-300 border border-[#1C2636] rounded-lg text-xs font-medium transition-colors whitespace-nowrap"
                >
                  Cancel
                </button>
              )}
              <button
                type="button"
                disabled={isScanning || (!selectedFile && writtenText.trim().length < 20)}
                onClick={handleRunScan}
                className="flex items-center gap-2 h-9 px-5 bg-indigo-600 hover:bg-indigo-500 disabled:bg-indigo-950/60 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium text-xs rounded-lg transition-colors whitespace-nowrap"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    <span>Scanning &amp; Checking Document...</span>
                  </>
                ) : (
                  <>
                    <ScanSearch className="w-3.5 h-3.5" />
                    <span>Scan &amp; Check Case Report</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      ) : (
        /* Stage 2: Scanned Verification & Graph Preview Workbench */
        <div className="space-y-5">
          {/* Non-Blocking Deterministic Fallback Banner (AI HTTP 429 / Quota Active) */}
          {scanResult.extractionMode === 'deterministic_fallback' && (
            <div className="p-3.5 rounded-xl bg-amber-950/35 border border-amber-700/60 flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5 min-w-0">
                  <div className="text-xs font-semibold text-amber-200">
                    Deterministic Fallback Extraction Used (AI Rate-Limit / HTTP 429 Active)
                  </div>
                  <p className="text-[11px] text-amber-200/85 leading-relaxed">
                    {scanResult.fallbackNotice?.message ||
                      'AI extraction is temporarily rate-limited (HTTP 429). Deterministic text, pattern, and IOC extraction completed automatically — you can review, edit, and click Create Case & Build Graph right away.'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={isScanning}
                onClick={handleRunScan}
                className="flex items-center gap-1.5 h-8 px-3 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                {isScanning ? <Loader2 className="w-3 h-3 animate-spin" /> : <Sparkles className="w-3 h-3" />}
                <span>Retry AI Scan</span>
              </button>
            </div>
          )}

          {/* Extraction Summary & Deterministic DSCT Pre-Check KPIs */}
          <div className="p-4 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-0.5 min-w-0">
                <div
                  className={`text-[11px] font-mono ${
                    scanResult.extractionMode === 'deterministic_fallback' ? 'text-amber-300' : 'text-emerald-400'
                  }`}
                >
                  {scanResult.extractionMode === 'deterministic_fallback'
                    ? 'Deterministic Scan Complete'
                    : 'Scan Complete'}{' '}
                  · {scanResult.documentTypeDetected}
                  {selectedFile ? ` · ${selectedFile.name}` : ''}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{scanResult.sourceSummary}</p>
              </div>
              <button
                type="button"
                disabled={isScanning}
                onClick={handleRunScan}
                className="flex items-center gap-1.5 h-7 px-2.5 rounded-lg bg-[#121A29] hover:bg-[#192438] border border-[#243247] text-[11px] text-slate-300 transition-colors whitespace-nowrap shrink-0"
              >
                {isScanning ? <Loader2 className="w-3 h-3 animate-spin" /> : <Sparkles className="w-3 h-3 text-indigo-400" />}
                <span>{scanResult.extractionMode === 'deterministic_fallback' ? 'Retry AI Scan' : 'Re-Scan'}</span>
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-[#141E2F]">
              <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
                <div className="text-[11px] text-slate-400">Selected Entities</div>
                <div className="text-sm font-mono tabular-nums font-semibold text-white mt-0.5">
                  {activeEntities.length} <span className="text-slate-500 text-xs">/ {reviewEntities.length}</span>
                </div>
              </div>
              <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
                <div className="text-[11px] text-slate-400">Verified Links</div>
                <div className="text-sm font-mono tabular-nums font-semibold text-sky-300 mt-0.5">
                  {activeRelations.length} <span className="text-slate-500 text-xs">/ {reviewRelations.length}</span>
                </div>
              </div>
              <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
                <div className="text-[11px] text-slate-400">Warshall R⁺ Paths</div>
                <div className="text-sm font-mono tabular-nums font-semibold text-violet-300 mt-0.5">
                  {dsctPreview ? dsctPreview.indirectPathsCount : '—'}
                </div>
              </div>
              <div className="px-3 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636]">
                <div className="text-[11px] text-slate-400">Regex IOCs Ready</div>
                <div className="text-sm font-mono tabular-nums font-semibold text-emerald-300 mt-0.5">
                  {dsctPreview ? dsctPreview.regexIocCount : '—'}
                </div>
              </div>
            </div>

            {/* Automated Verification Checks */}
            {scanResult.checks.length > 0 && (
              <div className="space-y-1.5 pt-2 border-t border-[#141E2F]">
                <div className="text-[11px] font-semibold text-slate-300">Document Verification Checks</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                  {scanResult.checks.map((chk, idx) => (
                    <div
                      key={idx}
                      className="flex items-start gap-2 px-2.5 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636] text-[11px]"
                    >
                      {chk.status === 'passed' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      ) : chk.status === 'warning' ? (
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                      ) : (
                        <Info className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="font-medium text-slate-200">{chk.label}</div>
                        <div className="text-slate-400 leading-snug">{chk.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Discovered Indirect Multi-Hop Preview */}
            {dsctPreview && dsctPreview.sampleIndirectChains.length > 0 && (
              <div className="pt-2 border-t border-[#141E2F] space-y-1.5">
                <div className="text-[11px] font-semibold text-violet-300 flex items-center gap-1.5">
                  <GitBranch className="w-3.5 h-3.5" />
                  <span>Indirect Multi-Hop Chains Preview (Roy-Warshall R⁺)</span>
                </div>
                <div className="space-y-1">
                  {dsctPreview.sampleIndirectChains.slice(0, 3).map((chain, i) => (
                    <div
                      key={i}
                      className="text-[11px] font-mono text-slate-300 bg-[#0D131F] border border-[#1C2636] rounded-md px-2.5 py-1.5 flex items-center justify-between gap-2"
                    >
                      <span className="truncate">{chain.path.join(' → ')}</span>
                      <span className="text-violet-300 tabular-nums shrink-0">+{chain.hops} hops</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Collapsible Extracted Timeline & Gaps */}
            {(scanResult.timeline.length > 0 || scanResult.evidenceGaps.length > 0) && (
              <div className="pt-2 border-t border-[#141E2F]">
                <button
                  type="button"
                  onClick={() => setShowTimeline((v) => !v)}
                  className="text-[11px] font-medium text-indigo-300 hover:text-indigo-200 flex items-center gap-1.5"
                >
                  <Clock className="w-3.5 h-3.5" />
                  <span>
                    {showTimeline ? 'Hide' : 'Inspect'} Extracted Timeline ({scanResult.timeline.length}) &amp; Evidence Gaps ({scanResult.evidenceGaps.length})
                  </span>
                </button>
                {showTimeline && (
                  <div className="mt-2.5 grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                    <div className="space-y-1.5">
                      <div className="font-semibold text-slate-300">Extracted Chronology</div>
                      {scanResult.timeline.length === 0 ? (
                        <p className="text-slate-500">No explicit timestamps parsed.</p>
                      ) : (
                        <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
                          {scanResult.timeline.map((ev, i) => (
                            <div key={i} className="p-2 rounded bg-[#0D131F] border border-[#1C2636]">
                              <div className="font-mono text-indigo-300">{ev.timestamp} · {ev.actor}</div>
                              <div className="text-slate-300 mt-0.5">{ev.summary}</div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="space-y-1.5">
                      <div className="font-semibold text-amber-300">Flagged Evidence Gaps</div>
                      {scanResult.evidenceGaps.length === 0 ? (
                        <p className="text-emerald-400">No major documentary gaps flagged.</p>
                      ) : (
                        <ul className="space-y-1 text-slate-300 list-disc list-inside">
                          {scanResult.evidenceGaps.map((g, i) => (
                            <li key={i}>{g}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Editable Case Metadata */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Verified Case Title
              </label>
              <input
                type="text"
                maxLength={120}
                value={reviewTitle}
                onChange={(e) => setReviewTitle(e.target.value)}
                className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3 text-xs text-white outline-none"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Incident Classification
              </label>
              <input
                type="text"
                maxLength={100}
                value={reviewIncidentType}
                onChange={(e) => setReviewIncidentType(e.target.value)}
                className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3 text-xs text-white outline-none"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Executive Case Summary
              </label>
              <textarea
                rows={2}
                maxLength={990}
                value={reviewDescription}
                onChange={(e) => setReviewDescription(e.target.value)}
                className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-lg px-3 py-2 text-xs text-slate-200 outline-none resize-none"
              />
            </div>
          </div>

          {/* Extracted Entities Checklist & Quick Editor */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-white">
                Extracted Evidence Entities ({activeEntities.length} selected)
              </h4>
              <span className="text-[11px] text-slate-400">
                Uncheck false positives or edit names/types before generating the graph
              </span>
            </div>

            <div className="rounded-xl border border-[#1C2636] bg-[#080C14] overflow-hidden">
              <div className="max-h-52 overflow-y-auto divide-y divide-[#141E2F]">
                {reviewEntities.map((ent, idx) => (
                  <div
                    key={ent.id}
                    className={`px-3 py-2 flex flex-wrap sm:flex-nowrap items-center gap-2 text-xs ${
                      ent.included ? '' : 'opacity-45'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={ent.included}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setReviewEntities((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, included: checked } : row))
                        );
                      }}
                      aria-label={`Include entity ${ent.name}`}
                      className="rounded border-slate-600 accent-indigo-500 shrink-0"
                    />
                    <span className="font-mono text-[11px] text-slate-400 w-32 truncate shrink-0" title={ent.id}>
                      {ent.id}
                    </span>
                    <input
                      type="text"
                      value={ent.name}
                      onChange={(e) => {
                        const val = e.target.value;
                        setReviewEntities((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, name: val } : row))
                        );
                      }}
                      className="flex-1 min-w-[140px] h-7 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500 rounded px-2 text-xs text-slate-100 outline-none"
                    />
                    <select
                      value={ent.type}
                      onChange={(e) => {
                        const val = e.target.value as EntityType;
                        setReviewEntities((prev) =>
                          prev.map((row, i) => (i === idx ? { ...row, type: val } : row))
                        );
                      }}
                      className="h-7 bg-[#0D131F] border border-[#1C2636] rounded px-2 text-[11px] font-mono text-indigo-300 outline-none shrink-0"
                    >
                      {ENTITY_TYPES.map((t) => (
                        <option key={t} value={t}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </div>
                ))}
              </div>

              {/* Inline Add Entity */}
              <div className="px-3 py-2 bg-[#0B101B] border-t border-[#1C2636] flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={newEntName}
                  onChange={(e) => setNewEntName(e.target.value)}
                  placeholder="Add missing entity name..."
                  className="flex-1 min-w-[160px] h-7 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded px-2.5 text-xs text-slate-200 placeholder-slate-500 outline-none"
                />
                <select
                  value={newEntType}
                  onChange={(e) => setNewEntType(e.target.value as EntityType)}
                  className="h-7 bg-[#080C14] border border-[#1C2636] rounded px-2 text-[11px] font-mono text-slate-300 outline-none"
                >
                  {ENTITY_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleAddManualEntity}
                  disabled={!newEntName.trim()}
                  className="flex items-center gap-1 h-7 px-2.5 rounded bg-[#162136] hover:bg-[#1E2C47] disabled:opacity-40 text-[11px] font-medium text-indigo-200 border border-[#263654] transition-colors whitespace-nowrap"
                >
                  <Plus className="w-3 h-3" />
                  <span>Add Entity</span>
                </button>
              </div>
            </div>
          </div>

          {/* Extracted Relationships Checklist & Quick Editor */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-white">
                Extracted Directed Relationships ({activeRelations.length} active)
              </h4>
              <span className="text-[11px] text-slate-400">
                Forms adjacency matrix M_R and drives Roy-Warshall R⁺ paths
              </span>
            </div>

            <div className="rounded-xl border border-[#1C2636] bg-[#080C14] overflow-hidden">
              <div className="max-h-48 overflow-y-auto divide-y divide-[#141E2F]">
                {reviewRelations.length === 0 ? (
                  <div className="px-3 py-4 text-center text-xs text-slate-500">
                    No directed links extracted yet. Add a link below to connect entities.
                  </div>
                ) : (
                  reviewRelations.map((rel, idx) => {
                    const endpointsValid = activeEntityIdSet.has(rel.source) && activeEntityIdSet.has(rel.target);
                    return (
                      <div
                        key={rel.id}
                        className={`px-3 py-2 flex flex-wrap sm:flex-nowrap items-center gap-2 text-xs ${
                          rel.included && endpointsValid ? '' : 'opacity-45'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={rel.included && endpointsValid}
                          disabled={!endpointsValid}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            setReviewRelations((prev) =>
                              prev.map((row, i) => (i === idx ? { ...row, included: checked } : row))
                            );
                          }}
                          aria-label={`Include relation ${rel.source} ${rel.label} ${rel.target}`}
                          className="rounded border-slate-600 accent-indigo-500 shrink-0"
                        />
                        <span className="font-mono text-[11px] text-sky-300 truncate max-w-[130px]" title={rel.source}>
                          {rel.source}
                        </span>
                        <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                        <input
                          type="text"
                          value={rel.label}
                          onChange={(e) => {
                            const val = e.target.value;
                            setReviewRelations((prev) =>
                              prev.map((row, i) => (i === idx ? { ...row, label: val } : row))
                            );
                          }}
                          className="w-32 h-7 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500 rounded px-2 text-[11px] font-mono text-indigo-300 outline-none"
                        />
                        <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                        <span className="font-mono text-[11px] text-emerald-300 truncate max-w-[130px]" title={rel.target}>
                          {rel.target}
                        </span>
                        <span className="ml-auto font-mono tabular-nums text-[11px] text-slate-400 shrink-0">
                          {Math.round((rel.confidence ?? 0.85) * 100)}%
                        </span>
                      </div>
                    );
                  })
                )}
              </div>

              {/* Inline Add Relation */}
              {activeEntities.length >= 2 && (
                <div className="px-3 py-2 bg-[#0B101B] border-t border-[#1C2636] flex flex-wrap items-center gap-2">
                  <select
                    value={newRelSource}
                    onChange={(e) => setNewRelSource(e.target.value)}
                    className="h-7 bg-[#080C14] border border-[#1C2636] rounded px-2 text-[11px] font-mono text-slate-200 outline-none max-w-[140px]"
                  >
                    <option value="">Source...</option>
                    {activeEntities.map((e) => (
                      <option key={e.id} value={e.id}>
                        {e.id}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={newRelLabel}
                    onChange={(e) => setNewRelLabel(e.target.value)}
                    placeholder="verb (e.g. accessed)"
                    className="w-32 h-7 bg-[#080C14] border border-[#1C2636] rounded px-2 text-[11px] font-mono text-slate-200 outline-none"
                  />
                  <select
                    value={newRelTarget}
                    onChange={(e) => setNewRelTarget(e.target.value)}
                    className="h-7 bg-[#080C14] border border-[#1C2636] rounded px-2 text-[11px] font-mono text-slate-200 outline-none max-w-[140px]"
                  >
                    <option value="">Target...</option>
                    {activeEntities.map((e) => (
                      <option key={e.id} value={e.id}>
                        {e.id}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={handleAddManualRelation}
                    disabled={!newRelSource || !newRelTarget || !newRelLabel.trim()}
                    className="flex items-center gap-1 h-7 px-2.5 rounded bg-[#162136] hover:bg-[#1E2C47] disabled:opacity-40 text-[11px] font-medium text-indigo-200 border border-[#263654] transition-colors whitespace-nowrap"
                  >
                    <Plus className="w-3 h-3" />
                    <span>Add Link</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Extracted Forensic Log Lines (for Unit 4 Regex / Units 5-6) */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-white">
              Extracted Raw Forensic Logs (Powers Unit 4 Regex IOCs &amp; CFG/PDA)
            </label>
            <textarea
              rows={3}
              maxLength={19800}
              value={reviewLogs}
              onChange={(e) => setReviewLogs(e.target.value)}
              placeholder="Extracted IPs, hashes, emails, file paths, and log excerpts..."
              className="w-full bg-[#080C14] border border-[#1C2636] focus:border-indigo-500 rounded-xl px-3 py-2 text-[11px] font-mono text-slate-300 outline-none resize-y"
            />
          </div>

          {/* RBAC Notice when Signed in as Viewer/Guest */}
          {!canCreateCase && (
            <div className="bg-amber-950/35 border border-amber-800/60 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs text-amber-200">
                <Lock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <div className="font-semibold text-amber-100">
                    Investigator or Administrator Role Needed to Save &amp; Build Graph
                  </div>
                  <p className="text-[11px] text-amber-200/85 leading-relaxed">
                    You are currently in read-only <span className="font-mono uppercase">{currentUser.role}</span> mode. Switch to Investigator to persist this scanned case to SQLite, or click Create Case below to verify server-enforced HTTP 403 protection.
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {onQuickSwitchToInvestigator && (
                  <button
                    type="button"
                    disabled={isSwitchingRole}
                    onClick={async () => {
                      setIsSwitchingRole(true);
                      setCommitError(null);
                      try {
                        await onQuickSwitchToInvestigator();
                      } finally {
                        setIsSwitchingRole(false);
                      }
                    }}
                    className="flex items-center gap-1.5 h-8 px-3 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-lg text-xs font-medium whitespace-nowrap transition-colors"
                  >
                    {isSwitchingRole ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <UserCheck className="w-3.5 h-3.5" />
                    )}
                    <span>Switch to Investigator</span>
                  </button>
                )}
                {onOpenAuth && (
                  <button
                    type="button"
                    onClick={onOpenAuth}
                    className="flex items-center gap-1.5 h-8 px-3 bg-amber-500/20 hover:bg-amber-500/30 text-amber-100 border border-amber-600/60 rounded-lg text-xs font-medium whitespace-nowrap transition-colors"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>Sign In</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {commitError && (
            <div className="bg-rose-950/40 border border-rose-800/70 rounded-xl px-4 py-3 flex items-start gap-2.5 text-xs text-rose-200">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span className="leading-relaxed">{commitError}</span>
            </div>
          )}

          {/* Stage 2 Final Build Graph Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-[#1C2636]">
            <span className="text-[11px] text-slate-400">
              Saves verified case to SQLite, computes DSCT Units 1–6, and opens the Evidence Graph.
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={isCreating}
                onClick={() => {
                  setScanResult(null);
                  setDsctPreview(null);
                  setCommitError(null);
                }}
                className="h-9 px-3.5 bg-[#121A29] hover:bg-[#192438] text-slate-300 border border-[#1C2636] rounded-lg text-xs font-medium transition-colors whitespace-nowrap"
              >
                Back
              </button>
              <button
                type="button"
                disabled={isCreating || activeEntities.length === 0}
                onClick={handleCommitCase}
                className="flex items-center gap-2 h-9 px-5 bg-indigo-600 hover:bg-indigo-500 disabled:bg-indigo-950/60 disabled:text-slate-500 disabled:cursor-not-allowed text-white font-medium text-xs rounded-lg transition-colors whitespace-nowrap"
              >
                {isCreating ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    <span>Building Case &amp; Graph...</span>
                  </>
                ) : (
                  <>
                    <GitBranch className="w-3.5 h-3.5" />
                    <span>Create Case &amp; Build Graph</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
