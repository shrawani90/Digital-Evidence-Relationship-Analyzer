import type {
  BuddyWorkspacePayload,
  CaseEvidenceContext,
  CharacterBuddyResult,
  DsctExplanationResult,
  FactGroundedInvestigationResult,
  GroundedHypothesis,
  GroundedObservation,
  HybridDsctAiSynthesis,
} from './geminiService.js';

export const DETERMINISTIC_AI_FALLBACK_MODEL = 'deterministic-dsct-fallback';

function pickTopEntities(context: CaseEvidenceContext, limit = 6) {
  return (Array.isArray(context.entities) ? context.entities : []).slice(0, limit);
}

function pickTopRelations(context: CaseEvidenceContext, limit = 8) {
  return (Array.isArray(context.relations) ? context.relations : []).slice(0, limit);
}

function pickTopIndirectPaths(context: CaseEvidenceContext, limit = 5) {
  return (Array.isArray(context.indirectPaths) ? context.indirectPaths : []).slice(0, limit);
}

function findEntitiesMentionedInQuestion(context: CaseEvidenceContext, question?: string) {
  if (!question || !question.trim()) return [];
  const lower = question.toLowerCase();
  return (context.entities || []).filter(
    (e) =>
      (e.id && lower.includes(e.id.toLowerCase())) ||
      (e.name && lower.includes(e.name.toLowerCase()))
  );
}

export function buildDeterministicBuddyResponse(params: {
  context: CaseEvidenceContext;
  workspaceContext: BuddyWorkspacePayload;
  question?: string;
  intent?: 'explain_screen' | 'ask_question' | 'explain_rbac_audit';
}): CharacterBuddyResult {
  const { context, workspaceContext, question, intent } = params;
  const tab = workspaceContext.activeTab || 'graph';
  const entities = context.entities || [];
  const relations = context.relations || [];
  const indirectPaths = context.indirectPaths || [];
  const dsct = workspaceContext.dsctSummary || {};
  const isViewer = workspaceContext.userRole === 'viewer';

  const observedEvidence: GroundedObservation[] = [];
  const investigativeHypotheses: GroundedHypothesis[] = [];
  const citedSet = new Set<string>();
  const addCite = (id?: string | null) => {
    if (id && typeof id === 'string' && id.trim()) citedSet.add(id.trim());
  };

  // Match any entities explicitly asked about
  const mentionedEntities = findEntitiesMentionedInQuestion(context, question);
  const selectedEnt =
    entities.find((e) => e.id === workspaceContext.selectedEntityId) || mentionedEntities[0] || null;

  let buddyMood: CharacterBuddyResult['buddyMood'] = isViewer ? 'viewer_restricted' : 'proof_verified';
  let headline = `${workspaceContext.activeTabLabel || 'Workspace'} · Deterministic Proof Summary`;
  let whatsGoingOn = '';
  let featureMechanism = '';
  let suggestedQuestions: string[] = [];

  if (intent === 'explain_rbac_audit' || (question && /rbac|403|permission|role|audit|viewer|edit/i.test(question))) {
    buddyMood = isViewer ? 'viewer_restricted' : 'proof_verified';
    headline = isViewer ? 'Read-Only Viewer RBAC Protection Active' : `${workspaceContext.userRole.toUpperCase()} Access & Audit Controls`;
    whatsGoingOn = isViewer
      ? `You are signed in as ${workspaceContext.userName} (Viewer). You can inspect the Evidence Graph, run all 6 DSCT units, view SQLite proofs, and review reports, while every write operation (creating/deleting cases, editing entities, committing IOCs, or sending emails) is blocked on the server with HTTP 403 and logged in SQLite.`
      : `You are signed in as ${workspaceContext.userName} (${workspaceContext.userRole}). Write endpoints for case creation, cloning, entity updates, demo data reset, and audited report delivery are authorized and recorded in the SQLite Audit & Delivery Log.`;
    featureMechanism =
      'Every mutating Express route validates the Bearer/session token and role server-side before touching SQLite or triggering email/export workflows, guaranteeing chain-of-custody integrity.';
    observedEvidence.push({
      fact: `Active session belongs to ${workspaceContext.userName} with server-verified role "${workspaceContext.userRole}" on case "${context.caseTitle}" (${entities.length} entities, ${relations.length} direct relations).`,
      citedIds: entities.slice(0, 3).map((e) => e.id),
      sourceModule: 'RBAC & Session Guard',
    });
    if (Array.isArray(context.auditLogs) && context.auditLogs.length > 0) {
      const latest = context.auditLogs[0];
      observedEvidence.push({
        fact: `Most recent SQLite audit record: ${latest.action} by ${latest.user_name} (${latest.user_role}) — ${latest.details || 'recorded'}.`,
        citedIds: [latest.target_id || context.caseId].filter(Boolean),
        timestamp: latest.timestamp,
        sourceModule: 'SQLite Audit Log',
      });
    }
    investigativeHypotheses.push({
      hypothesis: isViewer
        ? 'Switching to the Investigator or Admin role in the header dropdown will unlock write actions while preserving full audit attribution.'
        : 'Reviewing the Audit & Delivery Log after case edits confirms every state change and export is timestamped for chain-of-custody.',
      confidence: 'High',
      supportingIds: [context.caseId].filter(Boolean),
      recommendedVerification: 'Open the Audit Log drawer in the top toolbar to inspect HTTP 200 / 403 / 429 records.',
    });
    suggestedQuestions = [
      'Explain the highest-impact multi-hop path in this case',
      'Summarize the deterministic DSCT results on this view',
      'Which entities have missing timestamps or coverage gaps?',
    ];
  } else if (tab === 'graph' && workspaceContext.activePath) {
    const p = workspaceContext.activePath;
    buddyMood = 'path_highlighted';
    headline = `${p.hops}-Hop Reachability Path: ${p.source} -> ${p.target}`;
    whatsGoingOn = `The Evidence Graph is highlighting a ${p.hops}-hop directed chain from ${p.source} to ${p.target} across ${p.nodeIds.join(' -> ')}. Because each intermediate step exists as a directed relation in R, Roy-Warshall transitive closure proves ${p.target} is mathematically reachable from ${p.source}.`;
    featureMechanism =
      'Directed edges form Boolean adjacency matrix W0; shortest-path BFS traces the minimum hop chain while Roy-Warshall computes full transitive reachability R+ in O(n^3).';

    for (let i = 0; i < p.nodeIds.length - 1; i++) {
      const src = p.nodeIds[i];
      const dst = p.nodeIds[i + 1];
      const edge = relations.find((r) => r.source === src && r.target === dst);
      addCite(src);
      addCite(dst);
      observedEvidence.push({
        fact: edge
          ? `Hop ${i + 1}: ${src} —[${edge.label}]→ ${dst}${edge.confidence ? ` (confidence ${Math.round(edge.confidence * 100)}%)` : ''}.`
          : `Hop ${i + 1}: ${src} connects directly to ${dst} in the active graph.`,
        citedIds: [src, dst, ...(edge?.id ? [edge.id] : [])],
        timestamp: edge?.timestamp || 'Not recorded',
        sourceModule: 'Evidence Graph / Warshall R+',
      });
    }
    investigativeHypotheses.push({
      hypothesis: `Intermediate nodes (${p.nodeIds.slice(1, -1).join(', ') || p.source}) act as pivot artifacts linking ${p.source} to ${p.target}; verifying log timestamps along every hop will confirm causal sequence.`,
      confidence: 'High',
      supportingIds: p.nodeIds,
      recommendedVerification: 'Inspect Unit 2 (Warshall step matrix) and Unit 4 (Regex IOC logs) for matching timestamps.',
    });
    suggestedQuestions = [
      `Inspect ${p.source} and its direct neighbors`,
      'Show all indirect Warshall R+ connections in this case',
      'Check if raw logs contain IOCs matching this path',
    ];
  } else if (tab === 'relations') {
    const step = dsct.currentWarshallStep;
    buddyMood = 'proof_verified';
    headline = step ? `Unit 2 · Warshall Step W${step.k} (${step.pivot_node || 'Initial'})` : 'Unit 2 · Relations, Closure & Functions';
    whatsGoingOn = step
      ? `Unit 2 is currently inspecting Roy-Warshall step W${step.k}${step.pivot_node ? ` with pivot vertex ${step.pivot_node}` : ''}. ${step.description || ''} Across the full case, ${dsct.directEdges ?? relations.length} direct relations expand into ${dsct.totalClosurePairs ?? relations.length + indirectPaths.length} reachable pairs in R+ (${dsct.indirectConnectionsCount ?? indirectPaths.length} indirect multi-hop paths).`
      : `Unit 2 analyzes the ${relations.length} directed relations over ${entities.length} entities using Roy-Warshall transitive closure, property proofs (reflexive, symmetric, antisymmetric, transitive), Boolean composition R o S, quotient partitions V/R, and function bijectivity.`;
    featureMechanism =
      'Warshall updates reachability iteratively via W_k[i][j] = W_{k-1}[i][j] OR (W_{k-1}[i][k] AND W_{k-1}[k][j]), guaranteeing all indirect attack chains are discovered deterministically.';

    if (step) {
      addCite(step.pivot_node);
      observedEvidence.push({
        fact: `Warshall W${step.k}: ${step.description || 'Matrix step computed.'} Newly inferred indirect paths at this pivot: ${step.new_count ?? 0}.`,
        citedIds: step.pivot_node ? [step.pivot_node] : [],
        sourceModule: 'Unit 2 · Roy-Warshall',
      });
    }
    if (dsct.relationProperties) {
      const rp = dsct.relationProperties;
      observedEvidence.push({
        fact: `Active relation properties: Reflexive=${rp.reflexive?.holds ? 'Yes' : 'No'}, Symmetric=${rp.symmetric?.holds ? 'Yes' : 'No'}, Antisymmetric=${rp.antisymmetric?.holds ? 'Yes' : 'No'}, Transitive=${rp.transitive?.holds ? 'Yes' : 'No'}.`,
        citedIds: entities.slice(0, 3).map((e) => e.id),
        sourceModule: 'Unit 2 · Property Prover',
      });
    }
    if (dsct.functionAnalysis) {
      const fa = dsct.functionAnalysis;
      observedEvidence.push({
        fact: `Ownership function owner(file)->person: Function=${fa.is_function ? 'Yes' : 'No'}, Injective=${fa.injective ? 'Yes' : 'No'}, Surjective=${fa.surjective ? 'Yes' : 'No'}, Bijective=${fa.bijective ? 'Yes' : 'No'}.`,
        citedIds: [],
        sourceModule: 'Unit 2 · Function Analysis',
      });
    }
    investigativeHypotheses.push({
      hypothesis: 'Failure witnesses in transitivity highlight multi-hop relationships where an indirect connection exists without a single direct log event.',
      confidence: 'High',
      supportingIds: indirectPaths[0]?.path || entities.slice(0, 2).map((e) => e.id),
      recommendedVerification: 'Step through W1..Wn in Unit 2 or highlight the indirect chain on the Evidence Graph.',
    });
    suggestedQuestions = [
      'Which indirect multi-hop paths were newly inferred by Warshall?',
      'Explain why this relation is or is not an equivalence relation',
      'Compare Python Warshall against SQLite WITH RECURSIVE',
    ];
  } else if (tab === 'sql_db') {
    const cmp = workspaceContext.sqlContext?.comparison;
    buddyMood = 'proof_verified';
    headline = cmp?.mathematical_equivalence
      ? 'SQL WITH RECURSIVE === Python Warshall Verified'
      : 'SQLite Codd n-ary Relations & B-Tree Proof';
    whatsGoingOn = cmp
      ? `SQLite executed a WITH RECURSIVE fixed-point closure query (${cmp.sql_recursive?.time_ms ?? '?'} ms) and matched Python Roy-Warshall (${cmp.python_warshall?.time_ms ?? '?'} ms) with exact set equivalence (${cmp.mathematical_equivalence ? 'E_SQL === E_Warshall verified' : 'comparison ready'}).`
      : `This view models forensic links as Codd n-ary tuples edges(case_id, src, rel, dst, t, w, source_file, added_at) in SQLite with FOREIGN KEY, CHECK, and UNIQUE constraints, B-Tree index speedup benchmarks, and optional Firestore sync.`;
    featureMechanism =
      'SQL WITH RECURSIVE computes the least fixed point of the directed edge relation using relational union and join, yielding the exact same reachable pairs as Warshall Boolean matrix closure.';
    observedEvidence.push({
      fact: `Active SQLite case "${context.caseTitle}" contains ${entities.length} entity rows and ${relations.length} n-ary edge tuples (${indirectPaths.length} indirect reachable pairs).`,
      citedIds: entities.slice(0, 4).map((e) => e.id),
      sourceModule: 'SQLite n-ary Engine',
    });
    if (cmp) {
      observedEvidence.push({
        fact: `Closure equivalence check: SQL recursive (${cmp.sql_recursive?.time_ms ?? '?'} ms) vs Python Warshall (${cmp.python_warshall?.time_ms ?? '?'} ms) -> ${cmp.mathematical_equivalence ? 'IDENTICAL' : 'CHECK REQUIRED'}.`,
        citedIds: [context.caseId].filter(Boolean),
        sourceModule: 'SQL vs Warshall Verifier',
      });
    }
    investigativeHypotheses.push({
      hypothesis: 'Composite B-Tree indexing on (case_id, src, dst) accelerates repeated reachability lookups as case graphs scale.',
      confidence: 'High',
      supportingIds: [context.caseId].filter(Boolean),
      recommendedVerification: 'Run the B-Tree index speedup benchmark in this tab to measure indexed vs unindexed query latency.',
    });
    suggestedQuestions = [
      'Explain how the edges table enforces forensic integrity constraints',
      'Summarize the active case entities and indirect chains',
      'Check my RBAC permissions for SQLite mutations',
    ];
  } else if (tab === 'sets') {
    buddyMood = 'proof_verified';
    headline = `Unit 1 · Set Partition & 3-Set PIE (|U| = ${dsct.universeSize ?? entities.length})`;
    whatsGoingOn = `Universe U contains ${dsct.universeSize ?? entities.length} forensic artifacts partitioned across disjoint entity sets (Person, Device, File, Account, Event, IP). Partition validity is ${dsct.isPartitionValid === false ? 'flagged for review' : 'mathematically verified (mutually disjoint and exhaustive)'}.`;
    featureMechanism =
      'Every artifact belongs to exactly one entity type subset, while overlapping investigative properties (e.g., compromised, external, critical) are counted via the 3-set Principle of Inclusion-Exclusion.';
    const countsByType: Record<string, number> = {};
    entities.forEach((e) => {
      countsByType[e.type] = (countsByType[e.type] || 0) + 1;
    });
    observedEvidence.push({
      fact: `Subset cardinalities in U: ${Object.entries(countsByType).map(([k, v]) => `|${k}|=${v}`).join(', ')}.`,
      citedIds: entities.slice(0, 5).map((e) => e.id),
      sourceModule: 'Unit 1 · Set Theory',
    });
    investigativeHypotheses.push({
      hypothesis: 'Entities appearing in multiple PIE overlap sets represent high-priority pivot artifacts for triage.',
      confidence: 'Medium',
      supportingIds: entities.slice(0, 3).map((e) => e.id),
      recommendedVerification: 'Highlight individual subsets on the Evidence Graph and inspect their outgoing edges.',
    });
    suggestedQuestions = [
      'Inspect the highest-degree entity in this case',
      'Show indirect Warshall connections across these subsets',
      'Check if raw logs reveal additional unmapped entities',
    ];
  } else if (tab === 'automata') {
    const dfa = dsct.dfaVerdict;
    buddyMood = 'proof_verified';
    headline = `Unit 3 · DFA ${dfa?.isAccepted ? 'Accepted' : 'Rejected'} (${dfa?.finalState || 'q0'})`;
    whatsGoingOn = `The attack-pattern NFA (${dsct.nfaStatesCount ?? '?'} states) was determinized via Subset Construction into an equivalent DFA (${dsct.dfaStatesCount ?? '?'} states). Running input tape "${workspaceContext.dfaSequence || dfa?.input || 's a l e x'}" terminated in state ${dfa?.finalState || 'q0'} — verdict: ${dfa?.isAccepted ? 'MALICIOUS SEQUENCE ACCEPTED' : 'SEQUENCE REJECTED (BENIGN / INCOMPLETE)'}.`;
    featureMechanism =
      'Subset construction groups NFA epsilon-closures into deterministic power-set states so every input symbol in {s, a, l, e, x} triggers exactly one deterministic transition.';
    observedEvidence.push({
      fact: `Deterministic DFA execution on "${workspaceContext.dfaSequence || dfa?.input || 's a l e x'}" ended in ${dfa?.finalState || 'q0'} (${dfa?.isAccepted ? 'Accepting state' : 'Non-accepting state'}).`,
      citedIds: entities.slice(0, 2).map((e) => e.id),
      sourceModule: 'Unit 3 · DFA Simulator',
    });
    investigativeHypotheses.push({
      hypothesis: dfa?.isAccepted
        ? 'The observed event sequence matches the full multi-stage intrusion signature (recon/access/lateral/exfil).'
        : 'The current sequence lacks one or more attack-chain transitions required to reach an accepting alert state.',
      confidence: 'High',
      supportingIds: [],
      recommendedVerification: 'Test alternative symbol sequences over {s, a, l, e, x} to observe deterministic state transitions.',
    });
    suggestedQuestions = [
      'Correlate this attack stage with the Evidence Graph paths',
      'Check Unit 4 Regex IOCs extracted from raw case logs',
      'Explain why PDA stack memory is needed beyond a DFA',
    ];
  } else if (tab === 'regex') {
    buddyMood = 'proof_verified';
    headline = `Unit 4 · ${dsct.regexTotalIocs ?? 0} Deterministic Regex IOCs Extracted`;
    whatsGoingOn = `The deterministic Regular Expression engine scanned the case logs and extracted ${dsct.regexTotalIocs ?? 0} structured indicators of compromise (IPv4 addresses, SHA-256/MD5 hashes, emails, file paths, and ISO timestamps) for case "${context.caseTitle}".`;
    featureMechanism =
      'Regular languages recognize linear token patterns in O(n) scan time, making deterministic regex ideal for reproducible IOC extraction from raw forensic logs.';
    const iocSummary = (context as Record<string, any>).regexIocs || {};
    observedEvidence.push({
      fact:
        typeof iocSummary === 'object' && Object.keys(iocSummary).length > 0
          ? `Regex IOC breakdown: ${Object.entries(iocSummary).map(([k, v]: [string, any]) => `${k}=${Array.isArray(v) ? v.length : (v?.count ?? v)}`).join(', ')}.`
          : `Total deterministic Regex IOC hits recorded: ${dsct.regexTotalIocs ?? 0}.`,
      citedIds: entities.filter((e) => e.type === 'ip' || e.type === 'file' || e.type === 'account').slice(0, 4).map((e) => e.id),
      sourceModule: 'Unit 4 · Regex IOC Engine',
    });
    investigativeHypotheses.push({
      hypothesis: 'Any IP address, email, or file hash extracted in Unit 4 that does not yet appear in the entity table may represent an unattributed external pivot.',
      confidence: 'Medium',
      supportingIds: entities.filter((e) => e.type === 'ip').slice(0, 3).map((e) => e.id),
      recommendedVerification: 'Compare extracted Unit 4 IOCs against the Evidence Database or commit verified IOCs in the AI Lab.',
    });
    suggestedQuestions = [
      'Which entities on the Evidence Graph are IPs or files?',
      'Explain the highest-impact multi-hop path in this case',
      'Check Unit 5 CFG parsing for structured log syntax',
    ];
  } else if (tab === 'cfg') {
    buddyMood = 'proof_verified';
    headline = 'Unit 5 · Context-Free Grammar Log Parse Tree';
    whatsGoingOn = `The CFG parser applies formal production rules to decompose the forensic log line "${(workspaceContext.cfgLine || dsct.cfgParsedLine || '').slice(0, 120)}" into a structured derivation tree separating timestamp, severity tag, actor, action, artifact, and network attributes.`;
    featureMechanism =
      'Context-free grammars (V, Sigma, R, S) capture hierarchical log syntax that flat regular expressions cannot cleanly nest or validate.';
    observedEvidence.push({
      fact: `Active parsed log line: "${(workspaceContext.cfgLine || dsct.cfgParsedLine || 'Default forensic alert line').slice(0, 160)}".`,
      citedIds: entities.slice(0, 2).map((e) => e.id),
      sourceModule: 'Unit 5 · CFG Parser',
    });
    investigativeHypotheses.push({
      hypothesis: 'Malformed or truncated log lines that fail CFG derivation can signal log tampering or parser evasion attempts.',
      confidence: 'Medium',
      supportingIds: [],
      recommendedVerification: 'Test raw lines from the active case sample logs inside Unit 5 to confirm syntactic well-formedness.',
    });
    suggestedQuestions = [
      'Check Unit 6 PDA stack validation on nested payloads',
      'Summarize all entities and direct links in this case',
      'Show Warshall transitive reachability chains',
    ];
  } else if (tab === 'pda') {
    const pda = dsct.pdaVerdict;
    buddyMood = 'proof_verified';
    headline = `Unit 6 · PDA Stack ${pda?.isAccepted ? 'Balanced (Valid)' : 'Mismatch (Rejected)'}`;
    whatsGoingOn = `The Pushdown Automaton evaluated "${workspaceContext.pdaInput || pda?.input || ''}" using LIFO stack memory and returned ${pda?.isAccepted ? 'ACCEPTED (all nested delimiters balanced cleanly)' : `REJECTED (${pda?.errorMessage || 'unmatched or misnested delimiter'})`}.`;
    featureMechanism =
      'By pushing opening delimiters onto an unbounded LIFO stack and popping matching closing delimiters, a PDA recognizes nested context-free structures that finite-state DFAs cannot validate due to the Pumping Lemma.';
    observedEvidence.push({
      fact: `PDA input "${workspaceContext.pdaInput || pda?.input || ''}" verdict: ${pda?.isAccepted ? 'VALID' : 'REJECTED'}. Remaining stack: [${(pda?.finalStack || []).join(', ')}].`,
      citedIds: [],
      sourceModule: 'Unit 6 · PDA Engine',
    });
    investigativeHypotheses.push({
      hypothesis: pda?.isAccepted
        ? 'The payload container structure is syntactically balanced and ready for deeper artifact inspection.'
        : 'Unbalanced payload delimiters often indicate truncated exfiltration buffers, obfuscated scripts, or corrupted JSON/archive wrappers.',
      confidence: 'High',
      supportingIds: [],
      recommendedVerification: 'Step through the PDA stack snapshots in Unit 6 to pinpoint the exact character index where the stack diverged.',
    });
    suggestedQuestions = [
      'Explain Unit 3 DFA vs Unit 6 PDA capabilities',
      'Summarize the active case Evidence Graph',
      'Review RBAC and audit logging controls',
    ];
  } else {
    // Default / Graph overview / Database / AI Lab / Selected Entity inspection
    if (selectedEnt) {
      const outgoing = relations.filter((r) => r.source === selectedEnt.id);
      const incoming = relations.filter((r) => r.target === selectedEnt.id);
      const touchingIndirect = indirectPaths.filter(
        (p) => p.source === selectedEnt.id || p.target === selectedEnt.id || p.path.includes(selectedEnt.id)
      );
      addCite(selectedEnt.id);
      headline = `Entity Inspection: ${selectedEnt.name} (${selectedEnt.id})`;
      whatsGoingOn = `${selectedEnt.name} (${selectedEnt.type}) participates in ${incoming.length} incoming and ${outgoing.length} outgoing direct relations in "${context.caseTitle}", and appears along ${touchingIndirect.length} Roy-Warshall multi-hop reachability chains.`;
      featureMechanism =
        'Every direct incident edge is stored in SQLite and fed into the deterministic Roy-Warshall closure matrix to surface hidden multi-hop connections.';
      observedEvidence.push({
        fact: `${selectedEnt.id} (${selectedEnt.type}): ${selectedEnt.description || selectedEnt.name}. Direct degree: ${incoming.length} in / ${outgoing.length} out.`,
        citedIds: [selectedEnt.id],
        timestamp: selectedEnt.timestamp || 'Not recorded',
        sourceModule: 'Entity Record',
      });
      outgoing.slice(0, 2).forEach((rel) => {
        addCite(rel.target);
        observedEvidence.push({
          fact: `Direct outgoing relation: ${rel.source} —[${rel.label}]→ ${rel.target}.`,
          citedIds: [rel.source, rel.target],
          timestamp: rel.timestamp || 'Not recorded',
          sourceModule: 'Directed Relation',
        });
      });
      if (touchingIndirect[0]) {
        const ind = touchingIndirect[0];
        ind.path.forEach(addCite);
        observedEvidence.push({
          fact: `Indirect Warshall chain (${ind.hops} hops): ${ind.path.join(' -> ')}.`,
          citedIds: ind.path,
          sourceModule: 'Unit 2 · Warshall R+',
        });
      }
      investigativeHypotheses.push({
        hypothesis: `${selectedEnt.name} serves as a key investigative node connecting ${incoming.length > 0 && outgoing.length > 0 ? 'upstream actors to downstream targets' : outgoing.length > 0 ? 'originating activity to target artifacts' : 'inbound activity as an affected target'}.`,
        confidence: 'Medium',
        supportingIds: [selectedEnt.id, ...outgoing.slice(0, 2).map((r) => r.target)],
        recommendedVerification: 'Use the Graph Path Finder or Unit 4 Regex IOC logs to verify timestamps around this entity.',
      });
      suggestedQuestions = [
        'Explain all indirect Warshall multi-hop chains in this case',
        'Check Regex IOCs matching this entity',
        'Review RBAC and audit log protections',
      ];
    } else {
      headline = `${context.caseTitle} · Deterministic Case Overview`;
      whatsGoingOn = `Active case "${context.caseTitle}" (${context.incidentType}) tracks ${entities.length} forensic entities and ${relations.length} direct relations, yielding ${indirectPaths.length} indirect Roy-Warshall multi-hop connections.${indirectPaths[0] ? ` Longest highlighted chain reaches ${indirectPaths[0].hops} hops (${indirectPaths[0].source} -> ${indirectPaths[0].target}).` : ''}`;
      featureMechanism =
        'The workspace combines the directed Evidence Graph with Python DSCT Units 1-6, SQLite Codd n-ary relations, and audited RBAC controls.';
      pickTopRelations(context, 2).forEach((rel) => {
        addCite(rel.source);
        addCite(rel.target);
        observedEvidence.push({
          fact: `Observed link: ${rel.source} —[${rel.label}]→ ${rel.target}.`,
          citedIds: [rel.source, rel.target],
          timestamp: rel.timestamp || 'Not recorded',
          sourceModule: 'Evidence Graph',
        });
      });
      if (indirectPaths[0]) {
        const ind = indirectPaths[0];
        ind.path.forEach(addCite);
        observedEvidence.push({
          fact: `Warshall R+ indirect reachability (${ind.hops} hops): ${ind.path.join(' -> ')}.`,
          citedIds: ind.path,
          sourceModule: 'Unit 2 · Warshall R+',
        });
      }
      investigativeHypotheses.push({
        hypothesis:
          indirectPaths.length > 0
            ? `Multi-hop reachability from ${indirectPaths[0].source} to ${indirectPaths[0].target} suggests a lateral or staged forensic chain worth verifying hop-by-hop.`
            : 'Additional raw logs or document scans may uncover intermediate pivot nodes linking existing entities.',
        confidence: indirectPaths.length > 0 ? 'High' : 'Medium',
        supportingIds: indirectPaths[0]?.path || entities.slice(0, 3).map((e) => e.id),
        recommendedVerification: 'Click any node or multi-hop badge on the Evidence Graph, or inspect Unit 2 Warshall steps.',
      });
      suggestedQuestions = [
        entities[0] ? `Inspect ${entities[0].id} and its connections` : 'Inspect key entities in this case',
        'Explain Warshall transitive closure for this case',
        'Check my role permissions and audit log status',
      ];
    }
  }

  observedEvidence.forEach((o) => o.citedIds.forEach(addCite));
  investigativeHypotheses.forEach((h) => h.supportingIds.forEach(addCite));

  return {
    model: DETERMINISTIC_AI_FALLBACK_MODEL,
    generatedAt: new Date().toISOString(),
    activeTab: tab,
    buddyMood,
    headline,
    whatsGoingOn,
    featureMechanism,
    observedEvidence: observedEvidence.slice(0, 4),
    investigativeHypotheses: investigativeHypotheses.slice(0, 3),
    citedIds: Array.from(citedSet).slice(0, 12),
    suggestedQuestions: suggestedQuestions.slice(0, 3),
  };
}

export function buildDeterministicInvestigationResponse(params: {
  mode: 'case_summary' | 'path_explanation' | 'anomaly_hypotheses' | 'custom_question';
  context: CaseEvidenceContext;
  question?: string;
  selectedPath?: { source: string; target: string; hops: number; path: string[] };
}): FactGroundedInvestigationResult {
  const { mode, context, question, selectedPath } = params;
  const entities = context.entities || [];
  const relations = context.relations || [];
  const indirectPaths = pickTopIndirectPaths(context, 5);
  const cited = new Set<string>();
  const observedEvidence: GroundedObservation[] = [];
  const investigativeHypotheses: GroundedHypothesis[] = [];
  const evidenceGaps: string[] = [
    'AI semantic synthesis hit a temporary HTTP 429 rate limit; this brief was generated deterministically from live case records and Python DSCT proofs.',
  ];

  // Detect entities missing timestamps or with zero relations
  const connected = new Set<string>();
  relations.forEach((r) => {
    connected.add(r.source);
    connected.add(r.target);
  });
  const unlinked = entities.filter((e) => !connected.has(e.id));
  if (unlinked.length > 0) {
    evidenceGaps.push(
      `${unlinked.length} entity record(s) have no direct graph edges yet: ${unlinked.slice(0, 4).map((e) => e.id).join(', ')}.`
    );
  }
  const missingTs = relations.filter((r) => !r.timestamp);
  if (missingTs.length > 0) {
    evidenceGaps.push(`${missingTs.length} directed relation(s) lack an explicit timestamp.`);
  }

  let executiveSummary = '';

  if (mode === 'path_explanation' && (selectedPath || indirectPaths[0])) {
    const targetPath = selectedPath || indirectPaths[0];
    executiveSummary = `Deterministic Path Proof (${targetPath.hops} hops): ${targetPath.source} reaches ${targetPath.target} through ${targetPath.path.join(' -> ')}. Each hop is backed by a directed relation in case "${context.caseTitle}", proving transitive reachability in R+ even while AI is rate-limited (HTTP 429).`;
    for (let i = 0; i < targetPath.path.length - 1; i++) {
      const s = targetPath.path[i];
      const d = targetPath.path[i + 1];
      const rel = relations.find((r) => r.source === s && r.target === d);
      cited.add(s);
      cited.add(d);
      observedEvidence.push({
        fact: rel
          ? `Hop ${i + 1}: ${s} —[${rel.label}]→ ${d}${rel.confidence ? ` (confidence ${Math.round(rel.confidence * 100)}%)` : ''}.`
          : `Hop ${i + 1}: ${s} links to ${d}.`,
        citedIds: [s, d],
        timestamp: rel?.timestamp || 'Not recorded',
        sourceModule: 'Warshall R+ Path Proof',
      });
    }
    investigativeHypotheses.push({
      hypothesis: `Intermediate node(s) ${targetPath.path.slice(1, -1).join(', ') || targetPath.source} represent the critical lateral pivot linking ${targetPath.source} to ${targetPath.target}.`,
      confidence: 'High',
      supportingIds: targetPath.path,
      recommendedVerification: 'Cross-check timestamps in Unit 4 Regex IOC logs and Unit 2 Warshall pivot matrices.',
    });
  } else {
    const mentioned = findEntitiesMentionedInQuestion(context, question);
    executiveSummary =
      mode === 'custom_question' && question
        ? `Deterministic Response to "${question.slice(0, 120)}": Case "${context.caseTitle}" (${context.incidentType}) contains ${entities.length} entities, ${relations.length} direct relations, and ${indirectPaths.length} indirect Roy-Warshall R+ paths.${mentioned.length > 0 ? ` Directly referenced entities found: ${mentioned.map((e) => e.id).join(', ')}.` : ''}`
        : `Deterministic Forensic Brief for "${context.caseTitle}" (${context.incidentType}): ${entities.length} seized artifacts and ${relations.length} directed relations produce ${indirectPaths.length} indirect multi-hop paths under Roy-Warshall transitive closure R+.`;

    pickTopEntities(context, 3).forEach((e) => {
      cited.add(e.id);
      observedEvidence.push({
        fact: `Entity ${e.id} (${e.type}): ${e.name}${e.description ? ` — ${e.description}` : ''}.`,
        citedIds: [e.id],
        timestamp: e.timestamp || 'Not recorded',
        sourceModule: 'Entity Table',
      });
    });

    pickTopRelations(context, 4).forEach((r) => {
      cited.add(r.source);
      cited.add(r.target);
      observedEvidence.push({
        fact: `Directed relation: ${r.source} —[${r.label}]→ ${r.target}.`,
        citedIds: [r.source, r.target],
        timestamp: r.timestamp || 'Not recorded',
        sourceModule: 'Evidence Graph',
      });
    });

    indirectPaths.slice(0, 2).forEach((p) => {
      p.path.forEach((id) => cited.add(id));
      observedEvidence.push({
        fact: `Roy-Warshall indirect reachability (${p.hops} hops): ${p.path.join(' -> ')}.`,
        citedIds: p.path,
        sourceModule: 'Unit 2 · Warshall R+',
      });
    });

    investigativeHypotheses.push({
      hypothesis:
        indirectPaths.length > 0
          ? `Indirect chain ${indirectPaths[0].source} -> ${indirectPaths[0].target} (${indirectPaths[0].hops} hops) indicates multi-stage progression across distinct hosts/artifacts.`
          : 'Graph connectivity is currently shallow; scanning additional incident reports or logs may reveal indirect chains.',
      confidence: indirectPaths.length > 0 ? 'High' : 'Medium',
      supportingIds: indirectPaths[0]?.path || entities.slice(0, 3).map((e) => e.id),
      recommendedVerification: 'Run Unit 2 Warshall pivot stepping and Unit 4 Regex IOC extraction on raw case logs.',
    });

    if (unlinked.length > 0) {
      investigativeHypotheses.push({
        hypothesis: `Unlinked artifact(s) (${unlinked.slice(0, 3).map((e) => e.id).join(', ')}) may belong to an undiscovered branch of the incident timeline.`,
        confidence: 'Low',
        supportingIds: unlinked.slice(0, 3).map((e) => e.id),
        recommendedVerification: 'Search raw logs in Unit 4 for references to these IDs or names.',
      });
    }
  }

  return {
    mode,
    model: DETERMINISTIC_AI_FALLBACK_MODEL,
    generatedAt: new Date().toISOString(),
    executiveSummary,
    observedEvidence: observedEvidence.slice(0, 8),
    investigativeHypotheses: investigativeHypotheses.slice(0, 4),
    citedIds: Array.from(cited).slice(0, 16),
    evidenceGaps: evidenceGaps.slice(0, 6),
  };
}

export function buildDeterministicDsctExplanation(params: {
  topic: 'warshall_step' | 'relation_properties' | 'selected_path' | 'quotient_partition' | 'function_bijectivity' | 'nfa_to_dfa';
  context: CaseEvidenceContext;
  payload: Record<string, any>;
  question?: string;
}): DsctExplanationResult {
  const { topic, context, payload } = params;
  const cited = new Set<string>();
  const observedMathematicalFacts: GroundedObservation[] = [];
  const investigativeHypotheses: GroundedHypothesis[] = [];

  let plainLanguageSummary = '';
  let forensicSignificance = '';

  if (topic === 'warshall_step') {
    const k = payload.k ?? 0;
    const pivot = payload.pivot_node || 'initial matrix';
    const newInf = Array.isArray(payload.new_inferences) ? payload.new_inferences : [];
    if (typeof pivot === 'string' && pivot !== 'initial matrix') cited.add(pivot);
    plainLanguageSummary = `Warshall Step W${k} evaluates pivot vertex "${pivot}". For every pair (i, j), if i can reach ${pivot} and ${pivot} can reach j, then i reaches j in W${k}. At this step, ${newInf.length} new indirect connection(s) were inferred.`;
    forensicSignificance = `Pivots that unlock multiple new paths in W${k} correspond to bridge hosts, accounts, or files where an attacker pivoted laterally during "${context.caseTitle}".`;
    observedMathematicalFacts.push({
      fact: `W${k} pivot=${pivot}: ${payload.description || `Discovered ${newInf.length} new transitive pair(s).`}`,
      citedIds: typeof pivot === 'string' ? [pivot] : [],
      sourceModule: 'Unit 2 · Roy-Warshall',
    });
    newInf.slice(0, 3).forEach((inf: any) => {
      const s = inf.source || inf[0];
      const t = inf.target || inf[1];
      if (s) cited.add(String(s));
      if (t) cited.add(String(t));
      observedMathematicalFacts.push({
        fact: `Newly inferred indirect link via ${pivot}: ${s} -> ${t}.`,
        citedIds: [String(s), String(t)].filter(Boolean),
        sourceModule: 'Warshall Closure R+',
      });
    });
  } else if (topic === 'relation_properties') {
    const name = payload.relation_name || 'Active Case Relation';
    plainLanguageSummary = `Relation Property Prover evaluated "${name}" across reflexivity, symmetry, antisymmetry, and transitivity. Each boolean verdict is mathematically witnessed directly from the matrix entries.`;
    forensicSignificance = 'Equivalence relations (reflexive + symmetric + transitive) cluster suspect aliases into equivalence classes, while partial orders (reflexive + antisymmetric + transitive) prove valid causal timelines.';
    for (const prop of ['reflexive', 'symmetric', 'antisymmetric', 'transitive']) {
      if (payload[prop]) {
        observedMathematicalFacts.push({
          fact: `${prop.toUpperCase()}: ${payload[prop].holds ? 'HOLDS' : 'FAILS'} — ${payload[prop].witness || 'Verified from relation matrix.'}`,
          citedIds: [],
          sourceModule: 'Unit 2 · Property Prover',
        });
      }
    }
  } else if (topic === 'selected_path') {
    const pathNodes: string[] = Array.isArray(payload.path) ? payload.path : [];
    pathNodes.forEach((n) => cited.add(n));
    plainLanguageSummary = `Selected reachability chain traverses ${Math.max(0, pathNodes.length - 1)} directed hop(s): ${pathNodes.join(' -> ') || 'N/A'}. Because every consecutive pair belongs to direct relation R, the endpoint pair belongs to transitive closure R+.`;
    forensicSignificance = 'Multi-hop path reconstruction proves how an initial entry actor or host indirectly impacted a downstream target asset.';
    observedMathematicalFacts.push({
      fact: `Verified path (${payload.hops ?? Math.max(0, pathNodes.length - 1)} hops): ${pathNodes.join(' -> ')}.`,
      citedIds: pathNodes,
      sourceModule: 'Evidence Graph / Warshall R+',
    });
  } else if (topic === 'quotient_partition') {
    const classes = Array.isArray(payload.quotient_set) ? payload.quotient_set : [];
    plainLanguageSummary = `The Quotient Set V/R partitions the graph into ${classes.length} disjoint equivalence class(es) where every member within a class shares mutual reachability or alias equivalence.`;
    forensicSignificance = 'Grouping artifacts into equivalence classes collapses alias sprawl and reveals strongly connected lateral movement clusters.';
    observedMathematicalFacts.push({
      fact: `Computed ${classes.length} equivalence class(es) in V/R.`,
      citedIds: classes.flatMap((c: any) => (Array.isArray(c?.members) ? c.members : [])).slice(0, 6),
      sourceModule: 'Unit 2 · Quotient Set',
    });
  } else if (topic === 'function_bijectivity') {
    plainLanguageSummary = `Function analysis on owner(file)->person verified: is_function=${payload.is_function ? 'Yes' : 'No'}, injective=${payload.injective ? 'Yes' : 'No'}, surjective=${payload.surjective ? 'Yes' : 'No'}, bijective=${payload.bijective ? 'Yes' : 'No'}.`;
    forensicSignificance = 'Injectivity checks whether multiple files map to the same suspect/owner, while surjectivity checks whether every person in the case owns at least one tracked file artifact.';
    observedMathematicalFacts.push({
      fact: `Function verdicts: Function=${Boolean(payload.is_function)}, Injective=${Boolean(payload.injective)}, Surjective=${Boolean(payload.surjective)}, Bijective=${Boolean(payload.bijective)}.`,
      citedIds: [],
      sourceModule: 'Unit 2 · Function Analysis',
    });
  } else {
    plainLanguageSummary = `Subset Construction determinizes the attack-pattern NFA into an equivalent DFA where each DFA state represents a set of simultaneously reachable NFA states. Both automata accept the exact same regular language of attack sequences.`;
    forensicSignificance = 'Deterministic finite automata execute in O(n) single-pass time with zero backtracking, enabling real-time SIEM/EDR sequence alerting.';
    observedMathematicalFacts.push({
      fact: `NFA states: ${payload?.nfa?.states?.length ?? '?'} -> Determinized DFA states: ${payload?.dfa?.states?.length ?? '?'}.`,
      citedIds: [],
      sourceModule: 'Unit 3 · NFA-to-DFA',
    });
  }

  investigativeHypotheses.push({
    hypothesis: 'Combining this deterministic DSCT proof with timestamped raw logs confirms both structural reachability and chronological causality.',
    confidence: 'High',
    supportingIds: Array.from(cited).slice(0, 5),
    recommendedVerification: 'Cross-reference cited entity IDs in the Evidence Graph and Unit 4 Regex IOC analyzer.',
  });

  return {
    topic,
    model: DETERMINISTIC_AI_FALLBACK_MODEL,
    generatedAt: new Date().toISOString(),
    plainLanguageSummary,
    observedMathematicalFacts,
    forensicSignificance,
    investigativeHypotheses,
    citedIds: Array.from(cited).slice(0, 12),
  };
}

export function buildDeterministicHybridSynthesis(params: {
  context: CaseEvidenceContext;
  submittedDfaSequence: string;
  submittedPdaInput: string;
  deterministicOutputs: {
    regex_analysis: any;
    dfa_analysis: any;
    cfg_analysis: any;
    pda_analysis: any;
  };
}): HybridDsctAiSynthesis {
  const { context, submittedDfaSequence, submittedPdaInput, deterministicOutputs } = params;
  const entities = context.entities || [];
  const regexEntries = Object.entries(deterministicOutputs.regex_analysis || {});
  const totalIocs = regexEntries.reduce((sum, [, v]: [string, any]) => sum + (Number(v?.count) || 0), 0);
  const dfa = deterministicOutputs.dfa_analysis || {};
  const pda = deterministicOutputs.pda_analysis || {};

  const observedEngineVerdicts: GroundedObservation[] = [
    {
      fact: `Regex IOC Engine extracted ${totalIocs} indicator(s) across ${regexEntries.length} forensic pattern families.`,
      citedIds: [],
      sourceModule: 'Unit 4 · Regex Engine',
    },
    {
      fact: `DFA Simulator evaluated "${submittedDfaSequence}" -> final state ${dfa.final_state || 'q0'} (${dfa.is_accepted ? 'ACCEPTED' : 'REJECTED'}).`,
      citedIds: [],
      sourceModule: 'Unit 3 · DFA',
    },
    {
      fact: `PDA Stack Validator evaluated "${submittedPdaInput}" -> ${pda.is_accepted ? 'VALID balanced structure' : `REJECTED (${pda.error_message || 'stack mismatch'})`}.`,
      citedIds: [],
      sourceModule: 'Unit 6 · PDA',
    },
  ];

  const correlatedCaseEntities: HybridDsctAiSynthesis['correlatedCaseEntities'] = [];
  const citedIds = new Set<string>();

  for (const [category, info] of regexEntries as Array<[string, any]>) {
    const matches: string[] = Array.isArray(info?.matches) ? info.matches : [];
    for (const val of matches.slice(0, 4)) {
      const lowerVal = String(val).toLowerCase();
      const matched = entities.find(
        (e) =>
          e.id.toLowerCase().includes(lowerVal) ||
          e.name.toLowerCase().includes(lowerVal) ||
          (e.description || '').toLowerCase().includes(lowerVal)
      );
      if (matched) citedIds.add(matched.id);
      correlatedCaseEntities.push({
        iocValue: String(val),
        iocType: info?.name || category,
        matchedEntityId: matched ? matched.id : 'UNMAPPED_NEW_IOC',
        relationshipNote: matched
          ? `Exact substring correlation with existing entity ${matched.name} (${matched.type}).`
          : 'Not yet present in active case entity table; eligible for investigator review and commit.',
      });
      if (correlatedCaseEntities.length >= 10) break;
    }
    if (correlatedCaseEntities.length >= 10) break;
  }

  return {
    model: DETERMINISTIC_AI_FALLBACK_MODEL,
    generatedAt: new Date().toISOString(),
    summary: `Deterministic Hybrid Triage (AI HTTP 429 fallback): Extracted ${totalIocs} Regex IOC(s), DFA "${submittedDfaSequence}" was ${dfa.is_accepted ? 'ACCEPTED' : 'REJECTED'} at ${dfa.final_state || 'q0'}, and PDA payload validation was ${pda.is_accepted ? 'VALID' : 'REJECTED'}. ${correlatedCaseEntities.filter((c) => c.matchedEntityId === 'UNMAPPED_NEW_IOC').length} unmapped IOC(s) are ready for review.`,
    observedEngineVerdicts,
    triageHypotheses: [
      {
        hypothesis:
          correlatedCaseEntities.some((c) => c.matchedEntityId === 'UNMAPPED_NEW_IOC')
            ? 'Unmapped IOCs extracted from logs may reveal external staging infrastructure or secondary accounts not yet linked in the Evidence Graph.'
            : 'Extracted log IOCs align closely with already tracked entities in the active case.',
        confidence: 'Medium',
        supportingIds: Array.from(citedIds).slice(0, 5),
        recommendedVerification: 'Commit verified unmapped IOCs (Investigator/Admin role) or inspect them in Unit 4.',
      },
    ],
    correlatedCaseEntities,
    suggestedNextChecks: [
      {
        module: 'dfa',
        input: dfa.is_accepted ? 's a l' : 's a l e x',
        rationale: dfa.is_accepted
          ? 'Compare against a partial benign/incomplete sequence to confirm DFA rejection boundary.'
          : 'Test full 5-stage attack trace to verify accepting path transitions.',
      },
      {
        module: 'pda',
        input: pda.is_accepted ? '{ [ ( payload.kdbx ) ]' : '{ [ ( payload.kdbx ) ] }',
        rationale: 'Contrast balanced vs unbalanced nested delimiters on the LIFO stack.',
      },
    ],
    citedIds: Array.from(citedIds),
  };
}
