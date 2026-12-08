import {
  ActiveGraphPathContext,
  CaseStudy,
  DSCTAnalysisResponse,
  EvidenceEntity,
  EvidenceRelation,
  User,
} from '../types';

export interface SnapshotExportOptions {
  targetCase: CaseStudy;
  currentUser: User;
  isActiveCase: boolean;
  dsctData?: DSCTAnalysisResponse | null;
  engineStatus?: string;
  activeTab?: string;
  activeGraphPath?: ActiveGraphPathContext | null;
  dfaSequence?: string;
  cfgLine?: string;
  pdaInput?: string;
}

export interface SnapshotExportSummary {
  format: 'json' | 'csv';
  filename: string;
  exportedAt: string;
  entityCount: number;
  relationCount: number;
  indirectPathCount: number;
  includesDsctContext: boolean;
}

function makeTimestampedFilename(caseId: string, ext: 'json' | 'csv', exportedAt: string): string {
  const safeSlug = (caseId || 'forensic_case')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 64);
  const stamp = exportedAt.replace(/[:.]/g, '-').replace(/Z$/, 'Z');
  return `${safeSlug}_snapshot_${stamp}.${ext}`;
}

/**
 * RFC 4180 CSV cell escaping with spreadsheet formula-injection neutralization.
 * Prefixes cells beginning with =, +, -, @, tab, or CR with a single quote so
 * spreadsheet applications treat forensic payloads strictly as literal text.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function triggerBrowserDownload(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Serializes a complete forensic case snapshot into structured JSON including
 * case metadata, entities, n-ary relationships, and active DSCT mathematical context.
 */
export function buildCaseJsonSnapshot(opts: SnapshotExportOptions): {
  payload: Record<string, unknown>;
  serialized: string;
  summary: SnapshotExportSummary;
} {
  const exportedAt = new Date().toISOString();
  const { targetCase, currentUser, isActiveCase, dsctData } = opts;
  const entities: EvidenceEntity[] = targetCase.entities || [];
  const relations: EvidenceRelation[] = targetCase.relations || [];
  const indirectPaths =
    isActiveCase && dsctData?.relations_and_closure?.indirect_connections
      ? dsctData.relations_and_closure.indirect_connections
      : [];

  const dsctAnalysisContext =
    isActiveCase && dsctData
      ? {
          engine: opts.engineStatus || dsctData.engine || 'Python DSCT Engine',
          activeWorkspace: {
            activeTab: opts.activeTab || 'graph',
            highlightedShortestPath: opts.activeGraphPath || null,
          },
          unit1_setTheory: {
            universeSize: dsctData.set_theory?.universe_size ?? entities.length,
            isPartitionValid: dsctData.set_theory?.is_partition_valid ?? true,
            cardinalities: dsctData.set_theory?.cardinalities || {},
            pie3Sets: dsctData.set_theory?.pie_3_sets || null,
          },
          unit2_relationsAndClosure: {
            directEdgeCount: dsctData.relations_and_closure?.direct_count ?? relations.length,
            totalClosurePairs: dsctData.relations_and_closure?.total_closure_pairs ?? 0,
            indirectConnectionsCount: indirectPaths.length,
            indirectPaths,
            properties: dsctData.relations_and_closure?.properties || null,
            quotientSet: dsctData.relations_and_closure?.quotient_set || [],
            compositionTotalPairs: dsctData.relation_composition?.total_composed_pairs ?? 0,
            functionAnalysis: dsctData.function_analysis
              ? {
                  is_function: dsctData.function_analysis.is_function,
                  injective: dsctData.function_analysis.injective,
                  surjective: dsctData.function_analysis.surjective,
                  bijective: dsctData.function_analysis.bijective,
                }
              : null,
          },
          unit3_automata: {
            dfaInputSequence: opts.dfaSequence || '',
            finalState: dsctData.dfa_analysis?.final_state || null,
            isAccepted: dsctData.dfa_analysis?.is_accepted ?? null,
            nfaStates: dsctData.nfa_to_dfa?.nfa?.states?.length ?? 0,
            dfaStates: dsctData.nfa_to_dfa?.dfa?.states?.length ?? 0,
          },
          unit4_regexIocs: Object.fromEntries(
            Object.entries(dsctData.regex_analysis || {}).map(([key, val]) => [
              key,
              {
                name: val?.name,
                count: val?.count || 0,
                matches: val?.matches || [],
              },
            ])
          ),
          unit5_cfg: {
            parsedLine: dsctData.cfg_analysis?.parsed_line || opts.cfgLine || '',
            startSymbol: dsctData.cfg_analysis?.grammar?.start_symbol || null,
          },
          unit6_pda: {
            inputString: dsctData.pda_analysis?.input_string || opts.pdaInput || '',
            isAccepted: dsctData.pda_analysis?.is_accepted ?? null,
            finalStack: dsctData.pda_analysis?.final_stack || [],
            errorMessage: dsctData.pda_analysis?.error_message || null,
          },
        }
      : null;

  const payload = {
    schemaVersion: '2.0',
    format: 'DERA_CASE_SNAPSHOT_JSON',
    exportedAt,
    exportedBy: {
      id: currentUser.id,
      name: currentUser.name,
      role: currentUser.role,
    },
    caseMetadata: {
      id: targetCase.id,
      title: targetCase.title,
      incidentType: targetCase.incidentType,
      description: targetCase.description,
      entityCount: entities.length,
      relationCount: relations.length,
      indirectPathCount: indirectPaths.length,
      hasSampleLogs: Boolean(targetCase.sampleLogs && targetCase.sampleLogs.trim().length > 0),
    },
    sampleLogs: targetCase.sampleLogs || '',
    entities: entities.map((e) => ({
      id: e.id,
      name: e.name,
      type: e.type,
      description: e.description || '',
      timestamp: e.timestamp || null,
      metadata: e.metadata || {},
    })),
    relations: relations.map((r) => ({
      id: r.id,
      source: r.source,
      target: r.target,
      label: r.label,
      confidence: r.confidence ?? null,
      timestamp: r.timestamp || null,
    })),
    dsctAnalysisContext,
  };

  const filename = makeTimestampedFilename(targetCase.id, 'json', exportedAt);
  const serialized = JSON.stringify(payload, null, 2);

  return {
    payload,
    serialized,
    summary: {
      format: 'json',
      filename,
      exportedAt,
      entityCount: entities.length,
      relationCount: relations.length,
      indirectPathCount: indirectPaths.length,
      includesDsctContext: Boolean(dsctAnalysisContext),
    },
  };
}

/**
 * Serializes a forensic case snapshot into a flat, spreadsheet-ready CSV table
 * covering case metadata, entities, direct n-ary relations, and Warshall R+ paths.
 */
export function buildCaseCsvSnapshot(opts: SnapshotExportOptions): {
  csv: string;
  summary: SnapshotExportSummary;
} {
  const exportedAt = new Date().toISOString();
  const { targetCase, currentUser, isActiveCase, dsctData } = opts;
  const entities: EvidenceEntity[] = targetCase.entities || [];
  const relations: EvidenceRelation[] = targetCase.relations || [];
  const indirectPaths =
    isActiveCase && dsctData?.relations_and_closure?.indirect_connections
      ? dsctData.relations_and_closure.indirect_connections
      : [];

  const headers = [
    'record_kind',
    'case_id',
    'case_title',
    'incident_type',
    'record_id',
    'entity_type',
    'name_or_predicate',
    'source_id',
    'target_id',
    'hops',
    'confidence',
    'timestamp',
    'description_or_path',
    'metadata_json',
  ];

  const rows: unknown[][] = [];

  // 1. Case summary header row
  rows.push([
    'CASE_META',
    targetCase.id,
    targetCase.title,
    targetCase.incidentType,
    targetCase.id,
    '',
    `exported_by:${currentUser.name} (${currentUser.role})`,
    '',
    '',
    indirectPaths.length,
    '',
    exportedAt,
    targetCase.description || '',
    JSON.stringify({
      entities: entities.length,
      relations: relations.length,
      indirectPaths: indirectPaths.length,
      dsctIncluded: Boolean(isActiveCase && dsctData),
    }),
  ]);

  // 2. Evidence entities
  for (const ent of entities) {
    rows.push([
      'ENTITY',
      targetCase.id,
      targetCase.title,
      targetCase.incidentType,
      ent.id,
      ent.type,
      ent.name,
      ent.id,
      '',
      0,
      '',
      ent.timestamp || '',
      ent.description || '',
      ent.metadata && Object.keys(ent.metadata).length > 0 ? JSON.stringify(ent.metadata) : '',
    ]);
  }

  // 3. Direct n-ary relations
  for (const rel of relations) {
    rows.push([
      'RELATION',
      targetCase.id,
      targetCase.title,
      targetCase.incidentType,
      rel.id,
      'direct_edge',
      rel.label,
      rel.source,
      rel.target,
      1,
      rel.confidence ?? '',
      rel.timestamp || '',
      `${rel.source} --[${rel.label}]--> ${rel.target}`,
      '',
    ]);
  }

  // 4. Transitive closure inferred multi-hop paths (R+) when active DSCT analysis is available
  indirectPaths.forEach((p, idx) => {
    rows.push([
      'INDIRECT_PATH',
      targetCase.id,
      targetCase.title,
      targetCase.incidentType,
      `r_plus_${idx + 1}`,
      'warshall_r_plus',
      'transitive_reachability',
      p.source,
      p.target,
      p.hops,
      '',
      exportedAt,
      Array.isArray(p.path) ? p.path.join(' -> ') : `${p.source} -> ${p.target}`,
      '',
    ]);
  });

  const csvLines = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((r) => r.map(escapeCsvCell).join(',')),
  ];

  // UTF-8 BOM ensures clean Unicode rendering (arrows/accented names) when opened directly in Excel
  const csv = '\uFEFF' + csvLines.join('\r\n');
  const filename = makeTimestampedFilename(targetCase.id, 'csv', exportedAt);

  return {
    csv,
    summary: {
      format: 'csv',
      filename,
      exportedAt,
      entityCount: entities.length,
      relationCount: relations.length,
      indirectPathCount: indirectPaths.length,
      includesDsctContext: Boolean(isActiveCase && dsctData),
    },
  };
}

export function downloadCaseJsonSnapshot(opts: SnapshotExportOptions): SnapshotExportSummary {
  const { serialized, summary } = buildCaseJsonSnapshot(opts);
  triggerBrowserDownload(serialized, 'application/json;charset=utf-8', summary.filename);
  return summary;
}

export function downloadCaseCsvSnapshot(opts: SnapshotExportOptions): SnapshotExportSummary {
  const { csv, summary } = buildCaseCsvSnapshot(opts);
  triggerBrowserDownload(csv, 'text/csv;charset=utf-8', summary.filename);
  return summary;
}
