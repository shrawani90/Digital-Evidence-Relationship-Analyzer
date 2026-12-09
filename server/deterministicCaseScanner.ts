import type {
  ScannedCaseDocumentResult,
  ScannedCaseEntity,
  ScannedCaseRelation,
  ScannedDocumentCheck,
  ScannedTimelineEvent,
} from './geminiService.js';

export interface DeterministicScanInput {
  writtenText?: string;
  extractedDocText?: string;
  fileName?: string;
  fileMimeType?: string;
  retryAfterSec?: number;
  rateLimitReason?: string;
}

const STOP_PERSON_PHRASES = new Set([
  'official digital',
  'digital forensics',
  'incident response',
  'enterprise cyber',
  'cyber defense',
  'response unit',
  'insider threat',
  'cloud payroll',
  'payroll exfiltration',
  'executive case',
  'case history',
  'case reference',
  'issuing authority',
  'date issued',
  'chronological incident',
  'incident timeline',
  'preserved raw',
  'firewall logs',
  'corporate sso',
  'sso account',
  'engineering laptop',
  'finance database',
  'database server',
  'bulk sql',
  'sql dump',
  'dump event',
  'external staging',
  'staging server',
  'payroll ledger',
  'billing database',
  'vpn gateway',
  'transfer complete',
  'unauthorized access',
  'unauthorized database',
  'lateral movement',
  'wire fraud',
  'account compromise',
  'data exfiltration',
  'official incident',
  'incident report',
  'forensic timeline',
  'meridian logistics',
  'senior database',
  'database contractor',
  'hardware token',
  'residential isp',
  'automated extraction',
  'outbound https',
  'confirmation email',
  'offshore drop',
  'security operations',
  'threat intelligence',
  'active directory',
  'domain controller',
  'workstation fin',
  'server prod',
]);

const KNOWN_FILE_EXTS =
  '(?:xlsx\\.gpg|tar\\.gz|docx|xlsx|pptx|pdf|odt|gpg|kdbx|ps1|exe|dll|zip|rar|7z|sql|csv|log|txt|md|eml|json|xml|sh|py|bat|vbs|js|bin|dmp|enc|locked|pem|key|crt|pcap|evtx|cfg|conf|ini)';

function sanitizeEntityId(raw: string, prefix: string, used: Set<string>): string {
  const stem = String(raw || '')
    .trim()
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 38);
  const base = stem ? (stem.toLowerCase().startsWith(prefix.toLowerCase()) ? stem : `${prefix}_${stem}`) : `${prefix}_1`;
  let candidate = base.slice(0, 48);
  let idx = 2;
  while (used.has(candidate)) {
    candidate = `${base.slice(0, 42)}_${idx++}`;
  }
  used.add(candidate);
  return candidate;
}

function detectIncidentType(text: string): string {
  const explicit = text.match(/^(?:classification|incident\s*type|category)\s*[:#-]\s*(.+)$/im);
  if (explicit && explicit[1].trim().length >= 3) {
    return explicit[1].trim().slice(0, 80);
  }
  const lower = text.toLowerCase();
  if (/ransomware|ransom\s+note|decryptor|\.locked\b|\.enc\b|shadow\s+cop|mass\s+encrypt/i.test(lower)) {
    return 'Ransomware & Lateral Movement';
  }
  if (/insider|payroll|exfiltrat|bulk\s+sql|data\s+dump|staging\s+server|stolen\s+ledger/i.test(lower)) {
    return 'Insider Threat & Data Exfiltration';
  }
  if (/wire\s+transfer|invoice|swift|iban|crypto|wallet|launder|fraud/i.test(lower)) {
    return 'Financial & Wire Fraud';
  }
  if (/phish|credential\s+harvest|spoofed\s+email|malicious\s+attachment/i.test(lower)) {
    return 'Phishing & Credential Theft';
  }
  if (/cloud|aws|gcp|azure|oauth|sso|token\s+bypass|iam\b/i.test(lower)) {
    return 'Cloud & Identity Compromise';
  }
  if (/unauthorized|intrusion|brute\s*force|ssh\s+tunnel|vpn\s+gateway|lateral/i.test(lower)) {
    return 'Unauthorized Access & Lateral Movement';
  }
  return 'Digital Forensic Investigation';
}

function detectDocumentType(fileName?: string, fileMimeType?: string, hasText?: boolean): string {
  const mime = (fileMimeType || '').toLowerCase();
  if (mime === 'application/pdf') return 'PDF Case Report (Deterministic Scan)';
  if (mime.startsWith('image/')) return 'Image / Scanned Exhibit (Deterministic Scan)';
  if (mime.includes('wordprocessingml') || mime.includes('opendocument')) {
    return 'Office Case Document (Deterministic Scan)';
  }
  if (fileName) return 'Uploaded Text/Log Document (Deterministic Scan)';
  return hasText ? 'Written Official Case Report (Deterministic Scan)' : 'Forensic Case Intake (Deterministic Scan)';
}

function extractTitle(combinedText: string, fileName?: string): string {
  const lines = combinedText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  let caseRef = '';
  let classification = '';

  for (const line of lines.slice(0, 14)) {
    const refMatch = line.match(/^(?:case\s*(?:ref|reference|id|number|#)?|incident\s*(?:id|ref|number)?)\s*[:#-]\s*(.+)$/i);
    if (refMatch && !caseRef) {
      caseRef = refMatch[1].trim().slice(0, 48);
    }
    const subjMatch = line.match(/^(?:subject|title|classification|incident\s*title)\s*[:#-]\s*(.+)$/i);
    if (subjMatch && !classification) {
      classification = subjMatch[1].trim().slice(0, 72);
    }
    const officialMatch = line.match(/^(?:OFFICIAL\s+)?INCIDENT\s+REPORT\s+([A-Z0-9_-]+)\s*[:\-]\s*(.+)$/i);
    if (officialMatch) {
      return `${officialMatch[1].trim()}: ${officialMatch[2].trim()}`.slice(0, 110);
    }
  }

  if (caseRef && classification) {
    return `${caseRef}: ${classification}`.slice(0, 110);
  }
  if (classification) {
    return classification.slice(0, 110);
  }
  if (caseRef) {
    return `Case ${caseRef}`.slice(0, 110);
  }

  for (const line of lines.slice(0, 5)) {
    if (line.length >= 8 && line.length <= 105 && !/^20\d{2}-\d{2}-\d{2}/.test(line)) {
      return line.replace(/^#+\s*/, '').slice(0, 110);
    }
  }

  if (fileName) {
    const stem = fileName.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' ').trim();
    if (stem.length >= 3) return `Case: ${stem}`.slice(0, 110);
  }
  return 'Scanned Forensic Case (Deterministic)';
}

function extractDescription(combinedText: string, fileName?: string): string {
  const paragraphs = combinedText
    .split(/\r?\n\s*\r?\n/)
    .map((p) => p.replace(/\s+/g, ' ').trim())
    .filter((p) => p.length >= 40 && !/^20\d{2}-\d{2}-\d{2}T.*\[[A-Z_]+\]/.test(p));

  const narrative = paragraphs.find(
    (p) => !/^(?:OFFICIAL|Case Reference|Issuing Authority|Classification|Date Issued)/i.test(p)
  );
  if (narrative) {
    return narrative.replace(/^\d+\.\s*[A-Z ]+\s+/, '').slice(0, 900);
  }

  const fallbackLines = combinedText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length >= 20)
    .slice(0, 4)
    .join(' ');
  if (fallbackLines.length >= 20) {
    return fallbackLines.slice(0, 900);
  }

  if (fileName) {
    return `Forensic case created from uploaded exhibit "${fileName}" via deterministic fallback while AI quota was rate-limited. Review and refine extracted items below before building the Evidence Graph.`;
  }
  return 'Forensic case extracted via deterministic pattern and IOC analysis.';
}

function inferRelationVerb(segment: string, srcType: string, dstType: string): string {
  const lower = segment.toLowerCase();
  if (/exfiltrat|upload|transmit|egress|transferred|sent\s+to|drop\s+account/i.test(lower)) {
    if (dstType === 'ip' || dstType === 'account') return 'exfiltrated_to';
    return 'transferred_to';
  }
  if (/confirmation\s+email|smtp|rcpt=|emailed|phish/i.test(lower)) {
    return 'emailed';
  }
  if (/authentic|logged\s+in|logon|sso|token\s+bypass|vpn/i.test(lower)) {
    return 'authenticated_to';
  }
  if (/ssh\s+tunnel|tunnel|connected\s+to|originating\s+from|session/i.test(lower)) {
    return 'connected_to';
  }
  if (/export|dump|extract|queried|select\s+|db_export/i.test(lower)) {
    if (dstType === 'file') return 'exported';
    return 'queried';
  }
  if (/ran\s+|execut|powershell|launched|payload|script/i.test(lower)) {
    return 'executed';
  }
  if (/staged|copied|written|downloaded|saved/i.test(lower)) {
    return 'staged';
  }
  if (/encrypt|modif|tamper|altered|deleted/i.test(lower)) {
    return 'modified';
  }
  if (/access|opened|read|viewed/i.test(lower)) {
    return 'accessed';
  }
  if (srcType === 'person' && dstType === 'account') return 'used_account';
  if (srcType === 'person' && dstType === 'device') return 'operated';
  if (srcType === 'device' && dstType === 'ip') return 'connected_to';
  if (srcType === 'device' && dstType === 'file') return 'hosted_file';
  return 'linked_to';
}

function extractFirstTimestamp(text: string): string | null {
  const iso = text.match(/\b(20\d{2}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?|\s+\d{2}:\d{2}\s*UTC)?)\b/);
  if (iso) return iso[1].trim();
  const slash = text.match(/\b(\d{4}\/\d{2}\/\d{2}(?:\s+\d{2}:\d{2}(?::\d{2})?)?)\b/);
  if (slash) return slash[1].trim();
  return null;
}

export function buildDeterministicCaseScan(input: DeterministicScanInput): ScannedCaseDocumentResult {
  const nowIso = new Date().toISOString();
  const combinedParts = [input.extractedDocText?.trim(), input.writtenText?.trim()].filter(Boolean) as string[];
  const combinedText = combinedParts.join('\n\n').trim();
  const hasText = combinedText.length > 0;

  const usedIds = new Set<string>();
  const entities: ScannedCaseEntity[] = [];
  // Track aliases -> entityId so we can spot mentions in prose & logs accurately
  const aliasToEntityId = new Map<string, string>();
  const entityById = new Map<string, ScannedCaseEntity>();

  const registerEntity = (
    name: string,
    type: ScannedCaseEntity['type'],
    prefix: string,
    description: string,
    aliases: string[] = [],
    timestamp?: string
  ): ScannedCaseEntity => {
    const normalizedKey = name.trim().toLowerCase();
    const existingId =
      aliasToEntityId.get(normalizedKey) ||
      aliases.map((a) => aliasToEntityId.get(a.trim().toLowerCase())).find(Boolean);
    if (existingId && entityById.has(existingId)) {
      const existing = entityById.get(existingId)!;
      aliases.forEach((a) => {
        const k = a.trim().toLowerCase();
        if (k.length >= 3) aliasToEntityId.set(k, existing.id);
      });
      return existing;
    }

    const id = sanitizeEntityId(name, prefix, usedIds);
    const ent: ScannedCaseEntity = {
      id,
      name: name.trim().slice(0, 120),
      type,
      description: description.trim().slice(0, 360),
      timestamp: timestamp || nowIso,
    };
    entities.push(ent);
    entityById.set(id, ent);
    aliasToEntityId.set(normalizedKey, id);
    aliasToEntityId.set(id.toLowerCase(), id);
    aliases.forEach((a) => {
      const k = a.trim().toLowerCase();
      if (k.length >= 3) aliasToEntityId.set(k, id);
    });
    return ent;
  };

  if (hasText) {
    // 1. Extract IPv4 addresses
    const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
    for (const m of combinedText.matchAll(ipRegex)) {
      const ip = m[0];
      if (ip === '0.0.0.0' || ip === '127.0.0.1') continue;
      if (entities.length >= 24) break;
      registerEntity(ip, 'ip', 'IP', `IPv4 network indicator extracted deterministically (${ip}).`, [ip]);
    }

    // 2. Extract Email / Service Accounts & explicit user=/account identifiers
    const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    for (const m of combinedText.matchAll(emailRegex)) {
      const email = m[0];
      if (entities.length >= 24) break;
      registerEntity(email, 'account', 'Acct', `Account / email address referenced in case report (${email}).`, [
        email,
        email.split('@')[0],
      ]);
    }

    const kvUserRegex = /\b(?:user|account|login|username|rcpt)\s*(?:=|:|\s+account\s+)\s*([A-Za-z0-9._@-]{3,64})\b/gi;
    for (const m of combinedText.matchAll(kvUserRegex)) {
      const acct = m[1].replace(/[.,;)]+$/, '');
      if (acct.length < 3 || /^(?:the|from|with|using|that|this|was|and|for|local|admin)$/i.test(acct)) continue;
      if (entities.length >= 24) break;
      if (!aliasToEntityId.has(acct.toLowerCase())) {
        registerEntity(acct, 'account', 'Acct', `User or service account identifier extracted from case report (${acct}).`, [acct]);
      }
    }

    // 3. Extract Files & File Paths (deduplicating path + basename into single entity)
    const filePathRegex = new RegExp(
      `(?:\\/[A-Za-z0-9._\\/-]+\\.[A-Za-z0-9.]{2,12}|[A-Za-z]:\\\\[A-Za-z0-9._\\\\-]+\\.[A-Za-z0-9.]{2,12}|\\b[A-Za-z0-9][A-Za-z0-9._-]{1,60}\\.${KNOWN_FILE_EXTS}\\b)`,
      'gi'
    );
    for (const m of combinedText.matchAll(filePathRegex)) {
      const rawFile = m[0].replace(/[.,;)]+$/, '');
      if (rawFile.includes('@') || /^https?:/i.test(rawFile)) continue;
      const base = rawFile.split(/[\\/]/).pop() || rawFile;
      if (base.length < 4) continue;
      if (entities.length >= 24) break;
      registerEntity(
        base,
        'file',
        'File',
        rawFile !== base
          ? `Forensic artifact / file referenced at path ${rawFile}.`
          : `Forensic file artifact referenced in case report (${base}).`,
        [base, rawFile]
      );
    }

    // 4. Extract Devices / Hosts / Workstations / Servers / Gateways
    const hostKvRegex = /\b(?:host|src|workstation|laptop|server|gateway|database|db)\s*(?:=|:)\s*([A-Z0-9][A-Za-z0-9_-]{2,32})\b/gi;
    for (const m of combinedText.matchAll(hostKvRegex)) {
      const host = m[1].replace(/[.,;)]+$/, '');
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes('@')) continue;
      if (entities.length >= 24) break;
      registerEntity(host, 'device', 'Host', `Host or infrastructure system referenced in logs (${host}).`, [host]);
    }

    // Asset codes like ENG-LT-19, FIN-DB-02, GW-02, DEV-07, DB-PROD-01, FIN-01
    const assetCodeRegex = /\b((?:[A-Z]{2,6}-)?[A-Z]{2,6}-\d{1,4}|[A-Z]{2,5}-[A-Z]{2,5}-\d{1,3})\b/g;
    for (const m of combinedText.matchAll(assetCodeRegex)) {
      const code = m[1];
      // Skip case reference IDs like DFIR-2026-0419 or IR-2026-0991 or ISO dates
      if (/^(?:DFIR|IR|CASE|INC|CERT|CVE|SHA|MD5|ISO|UTC)-?\d{4}/i.test(code)) continue;
      if (/^\d{4}-\d{2}/.test(code)) continue;
      if (entities.length >= 24) break;
      // Check if preceded by descriptive noun (Workstation, Laptop, Server, Gateway, Database)
      const before = combinedText.slice(Math.max(0, (m.index || 0) - 36), m.index || 0);
      const roleMatch = before.match(/\b((?:Engineering|Finance|Billing|Corporate|VPN|External\s+Staging)\s+(?:Laptop|Workstation|Database\s+Server|Database|Server|Gateway)|(?:Workstation|Laptop|Database\s+Server|Database|Server|Gateway))\s+$/i);
      const displayName = roleMatch ? `${roleMatch[1].trim()} ${code}` : code;
      registerEntity(
        displayName,
        'device',
        'Host',
        `System / endpoint device extracted from case report (${displayName}).`,
        [code, displayName]
      );
    }

    // 5. Extract People / Suspects / Contractors / Named Actors
    const actorKvRegex = /\bactor\s*=\s*([A-Za-z][A-Za-z0-9._-]{2,48})\b/gi;
    for (const m of combinedText.matchAll(actorKvRegex)) {
      const pretty = m[1].replace(/_/g, ' ').trim();
      if (entities.length >= 24) break;
      registerEntity(pretty, 'person', 'Person', `Actor identified in case audit logs (${pretty}).`, [pretty, m[1]]);
    }

    const rolePersonRegex =
      /\b(?:suspect|contractor|employee|analyst|administrator|insider|director|manager|engineer|officer|operator|user)\s+([A-Z][a-z]{2,18}\s+[A-Z][a-z]{2,18})\b/gi;
    for (const m of combinedText.matchAll(rolePersonRegex)) {
      const name = m[1].trim();
      if (STOP_PERSON_PHRASES.has(name.toLowerCase())) continue;
      if (entities.length >= 24) break;
      registerEntity(name, 'person', 'Person', `Individual named in case report (${name}).`, [name]);
    }

    const verbPersonRegex =
      /\b([A-Z][a-z]{2,16}\s+[A-Z][a-z]{2,16})\s+(?:authenticated|logged|accessed|transferred|uploaded|exfiltrated|executed|ran|sent|modified|deleted|initiated|connected|downloaded|bypassed)\b/g;
    for (const m of combinedText.matchAll(verbPersonRegex)) {
      const name = m[1].trim();
      if (STOP_PERSON_PHRASES.has(name.toLowerCase())) continue;
      if (entities.length >= 24) break;
      registerEntity(name, 'person', 'Person', `Individual linked to forensic action in case report (${name}).`, [name]);
    }

    // 6. Extract Named Forensic Events if explicitly labeled
    const eventRegex = /\b([A-Z][A-Za-z0-9 ]{3,36}\s+(?:Event|Alert|Bypass|Attack|Breach|Exfiltration))\b/g;
    for (const m of combinedText.matchAll(eventRegex)) {
      const ev = m[1].trim();
      if (/^(?:OFFICIAL|INCIDENT|EXECUTIVE|CHRONOLOGICAL)/i.test(ev)) continue;
      if (entities.length >= 24) break;
      registerEntity(ev, 'event', 'Event', `Forensic event referenced in case report (${ev}).`, [ev]);
    }
  }

  // If an image or sparse file was uploaded with minimal/no text (e.g. scanned PNG while AI is 429),
  // still create editable starter entities so Step 2 & Graph Creation are never blocked!
  if (entities.length === 0) {
    const exhibitLabel = input.fileName || 'Uploaded_Case_Document';
    const fileEnt = registerEntity(
      exhibitLabel,
      'file',
      'Exhibit',
      input.fileMimeType?.startsWith('image/')
        ? 'Uploaded image/scanned exhibit. AI OCR is temporarily rate-limited (HTTP 429); add entities or paste text notes below.'
        : 'Uploaded case file awaiting manual entity review while AI quota resets.'
    );
    const evEnt = registerEntity(
      'Initial Case Intake Review',
      'event',
      'Event',
      'Case intake created during AI HTTP 429 rate-limit fallback.'
    );
    // Will be linked cleanly below
    void fileEnt;
    void evEnt;
  }

  // 7. Build Directed Forensic Relationships from Sentences & Log Lines
  const relations: ScannedCaseRelation[] = [];
  const seenEdges = new Set<string>();
  const aliasesSorted = Array.from(aliasToEntityId.entries()).sort((a, b) => b[0].length - a[0].length);

  const findOrderedMentions = (segment: string): Array<{ id: string; pos: number }> => {
    const lower = segment.toLowerCase();
    const hitsById = new Map<string, number>();

    for (const [alias, entId] of aliasesSorted) {
      if (alias.length < 3) continue;
      let idx = lower.indexOf(alias);
      while (idx !== -1) {
        const beforeChar = idx > 0 ? lower[idx - 1] : ' ';
        const afterChar = idx + alias.length < lower.length ? lower[idx + alias.length] : ' ';
        const validBoundary =
          !/[a-z0-9]/.test(beforeChar) && !/[a-z0-9]/.test(afterChar);
        if (validBoundary) {
          const prev = hitsById.get(entId);
          if (prev === undefined || idx < prev) {
            hitsById.set(entId, idx);
          }
          break;
        }
        idx = lower.indexOf(alias, idx + 1);
      }
    }

    return Array.from(hitsById.entries())
      .map(([id, pos]) => ({ id, pos }))
      .sort((a, b) => a.pos - b.pos);
  };

  const addEdge = (source: string, target: string, label: string, confidence: number, timestamp: string) => {
    if (!source || !target || source === target) return;
    if (!entityById.has(source) || !entityById.has(target)) return;
    const key = `${source}::${label}::${target}`;
    if (seenEdges.has(key)) return;
    seenEdges.add(key);
    relations.push({
      id: `rel_det_${Date.now()}_${relations.length + 1}`,
      source,
      target,
      label,
      confidence,
      timestamp,
    });
  };

  if (hasText) {
    // Split into lines and sentences to extract local directed chains
    const rawLines = combinedText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const segments: string[] = [];
    for (const line of rawLines) {
      if (/^20\d{2}-\d{2}-\d{2}/.test(line) || /\[[A-Z_]+\]/.test(line) || /^[-*•]\s+/.test(line)) {
        segments.push(line);
      } else {
        const parts = line.split(/(?<=[.!?])\s+(?=[A-Z0-9])/);
        segments.push(...parts);
      }
    }

    for (const seg of segments) {
      if (relations.length >= 60) break;
      const mentions = findOrderedMentions(seg);
      if (mentions.length < 2) continue;

      const ts = extractFirstTimestamp(seg) || nowIso;
      const isStructuredLog = /\[[A-Z_]+\]/.test(seg) || /\w+=\S+/.test(seg);
      const confidence = isStructuredLog ? 0.86 : 0.78;

      // Chain consecutive entities mentioned in the same event/sentence to preserve multi-hop R+ paths
      for (let i = 0; i < mentions.length - 1; i++) {
        const src = entityById.get(mentions[i].id)!;
        const dst = entityById.get(mentions[i + 1].id)!;
        const between = seg.slice(mentions[i].pos, mentions[i + 1].pos + 32);
        const verb = inferRelationVerb(between.length >= 8 ? between : seg, src.type, dst.type);
        addEdge(src.id, dst.id, verb, confidence, ts);
      }
    }
  }

  // Ensure sparse fallback cases (e.g. image-only upload during 429) have at least 1 starter link if >=2 entities exist
  if (relations.length === 0 && entities.length >= 2) {
    addEdge(entities[0].id, entities[1].id, 'referenced_in', 0.65, nowIso);
  }

  // 8. Extract Chronological Timeline Events
  const timeline: ScannedTimelineEvent[] = [];
  const seenTimeline = new Set<string>();
  if (hasText) {
    for (const rawLine of combinedText.split(/\r?\n/)) {
      const line = rawLine.replace(/^[-*•]\s*/, '').trim();
      if (line.length < 18) continue;
      const ts = extractFirstTimestamp(line);
      if (!ts) continue;
      if (/^Date Issued:/i.test(line)) continue;
      const summary = line.replace(ts, '').replace(/^[:\s-]+/, '').trim().slice(0, 220);
      if (summary.length < 8) continue;
      const key = `${ts}::${summary.slice(0, 60).toLowerCase()}`;
      if (seenTimeline.has(key)) continue;
      seenTimeline.add(key);

      const mentions = findOrderedMentions(line);
      const actorEnt = mentions.length > 0 ? entityById.get(mentions[0].id) : undefined;
      timeline.push({
        timestamp: ts,
        actor: actorEnt ? actorEnt.name : 'Forensic Log',
        summary,
      });
      if (timeline.length >= 20) break;
    }
    timeline.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }

  // 9. Extract Raw Forensic Log / IOC Lines for DSCT Unit 4 Regex Analyzer
  const logLines: string[] = [];
  const seenLogLines = new Set<string>();
  if (hasText) {
    const iocSignalRegex =
      /(?:\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b|\b[a-f0-9]{64}\b|\b[a-f0-9]{32}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\[[A-Z_]{3,}\]|\b(?:sha256|md5|src_ip|dst_ip|user|host)=)/i;
    for (const rawLine of combinedText.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (trimmed.length < 12) continue;
      if (iocSignalRegex.test(trimmed) || /^20\d{2}-\d{2}-\d{2}T/.test(trimmed)) {
        if (!seenLogLines.has(trimmed)) {
          seenLogLines.add(trimmed);
          logLines.push(trimmed.slice(0, 320));
        }
      }
      if (logLines.length >= 35) break;
    }
  }
  const sampleLogs = logLines.join('\n').slice(0, 19500);

  // 10. Compute Verification Checks & Evidence Gaps
  const connectedIds = new Set<string>();
  relations.forEach((r) => {
    connectedIds.add(r.source);
    connectedIds.add(r.target);
  });
  const orphanEntities = entities.filter((e) => !connectedIds.has(e.id));

  const fallbackMessage =
    input.fileMimeType?.startsWith('image/') && !hasText
      ? 'AI vision/OCR is temporarily rate-limited (HTTP 429). A starter exhibit case was created so you can add entities or paste notes now, or retry AI scanning shortly.'
      : 'AI service hit a temporary rate limit / quota cap (HTTP 429). Deterministic text, pattern, and IOC extraction completed your scan automatically so you can review, edit, and build the Evidence Graph right away.';

  const checks: ScannedDocumentCheck[] = [
    {
      label: 'AI Rate-Limit Fallback Active (HTTP 429)',
      status: 'warning',
      detail: fallbackMessage,
    },
    {
      label: 'Entity & Link Integrity',
      status: entities.length >= 2 && relations.length >= 1 ? 'passed' : 'warning',
      detail: `${entities.length} entities and ${relations.length} verified directed links extracted deterministically (all endpoints validated against entity IDs).`,
    },
    {
      label: 'IOC & Log Line Extraction',
      status: logLines.length > 0 ? 'passed' : 'info',
      detail:
        logLines.length > 0
          ? `Preserved ${logLines.length} forensic log/IOC lines for immediate DSCT Unit 4 Regex analysis.`
          : 'No structured IP, hash, or log lines detected in source text; you can paste raw logs below.',
    },
    {
      label: 'Chronology & Timestamps',
      status: timeline.length > 0 ? 'passed' : 'info',
      detail:
        timeline.length > 0
          ? `Extracted ${timeline.length} timestamped timeline ${timeline.length === 1 ? 'event' : 'events'} in chronological order.`
          : 'No explicit ISO/date timestamps found in text; default intake timestamp assigned.',
    },
  ];

  if (orphanEntities.length > 0) {
    checks.push({
      label: 'Unlinked Entities Detected',
      status: 'warning',
      detail: `${orphanEntities.length} extracted ${orphanEntities.length === 1 ? 'entity has' : 'entities have'} no direct link yet (${orphanEntities
        .slice(0, 3)
        .map((e) => e.id)
        .join(', ')}). You can link or uncheck them below.`,
    });
  }

  const evidenceGaps: string[] = [
    'AI semantic synthesis was bypassed due to temporary HTTP 429 quota/rate limiting; verify inferred relation labels and entity types below.',
  ];
  if (input.fileMimeType?.startsWith('image/') && !hasText) {
    evidenceGaps.push(
      'Uploaded image requires AI OCR or pasted transcript text to auto-extract entities from pixels.'
    );
  }
  if (input.fileMimeType === 'application/pdf' && !hasText) {
    evidenceGaps.push(
      'PDF appears to contain scanned images rather than embedded selectable text; paste key narrative text or retry AI scan once quota resets.'
    );
  }
  if (timeline.length === 0) {
    evidenceGaps.push('No explicit event timestamps were parsed from the source text.');
  }

  const title = extractTitle(combinedText, input.fileName);
  const incidentType = detectIncidentType(combinedText || input.fileName || '');
  const description = extractDescription(combinedText, input.fileName);
  const documentTypeDetected = detectDocumentType(input.fileName, input.fileMimeType, hasText);

  const sourceSummary = hasText
    ? `Deterministic forensic parser scanned ${combinedText.length.toLocaleString()} characters${input.fileName ? ` from "${input.fileName}"` : ''} while AI quota was rate-limited (HTTP 429), extracting ${entities.length} entities, ${relations.length} directed links, and ${logLines.length} IOC log lines.`
    : `Created editable starter intake for "${input.fileName || 'uploaded exhibit'}" while AI vision/OCR is rate-limited (HTTP 429). Add entities/links below or retry AI scan shortly.`;

  return {
    model: 'deterministic-fallback-v1',
    extractionMode: 'deterministic_fallback',
    fallbackNotice: {
      reason: 'RATE_LIMITED',
      httpStatus: 429,
      message: fallbackMessage,
      retryAfterSec: input.retryAfterSec || 15,
    },
    scannedAt: nowIso,
    documentTypeDetected,
    sourceSummary: sourceSummary.slice(0, 400),
    title,
    incidentType,
    description,
    entities,
    relations,
    sampleLogs,
    timeline,
    checks: checks.slice(0, 7),
    evidenceGaps: evidenceGaps.slice(0, 8),
  };
}
