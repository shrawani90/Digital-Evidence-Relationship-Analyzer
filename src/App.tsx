/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import {
  EvidenceEntity,
  EvidenceRelation,
  CaseStudy,
  DSCTAnalysisResponse,
  User,
  AiExplainRequestSeed,
  ActiveGraphPathContext,
  RelationsLiveContext,
  SqlDbLiveContext,
  DsctGraphHighlight,
} from './types';
import { DEFAULT_CASES } from './data/defaultCases';
import { requestDSCTAnalysis, computeImmediateIndirectPaths } from './services/dsctClient';
import {
  getStoredUser,
  getStoredToken,
  logoutUser,
  postAuditLog,
  subscribeSessionChange,
  handleSessionExpired,
  setFirebaseSessionUser,
  getAuthProvider,
  clearSession,
  verifyEmailToken,
  restoreSessionFromServer,
  verifyCurrentSession,
  createCaseOnServer,
  cloneCaseOnServer,
  deleteCaseOnServer,
  switchDemoRoleAccount,
  recordCaseExportAudit,
  seedDemoDataOnServer,
  fetchCasesFromServer,
  syncCaseToServer,
  GUEST_VIEWER_USER,
} from './services/authService';
import {
  downloadCaseJsonSnapshot,
  downloadCaseCsvSnapshot,
} from './services/snapshotExport';
import {
  subscribeFirebaseAuth,
  ensureUserProfile,
  signOutFirebase,
  syncCaseHeaderToFirestoreSafe,
} from './services/firestoreService';
import { Header, ActiveTab, DemoRoleTarget } from './components/Header';
import { GraphView } from './components/GraphView';
import {
  EvidenceDatabase,
  DbMutationResult,
  InitialEntityLinkInput,
} from './components/EvidenceDatabase';
import { SetTheoryView } from './components/SetTheoryView';
import { RelationsFunctionsView } from './components/RelationsFunctionsView';
import { AutomataView } from './components/AutomataView';
import { RegexForensicsView } from './components/RegexForensicsView';
import { CfgParseTreeView } from './components/CfgParseTreeView';
import { PdaView } from './components/PdaView';
import { CaseReportModal } from './components/CaseReportModal';
import { DatabaseSchemaView } from './components/DatabaseSchemaView';
import { AiAssistantPanel } from './components/AiAssistantPanel';
import { CharacterBuddy } from './components/CharacterBuddy';
import { AuthModal } from './components/AuthModal';
import { UserProfileModal } from './components/UserProfileModal';
import { CaseDashboardModal, CreateCaseInput } from './components/CaseDashboardModal';
import { AuditLogDrawer } from './components/AuditLogDrawer';
import { TestSuiteModal } from './components/TestSuiteModal';
import { GuidedDemoModal } from './components/GuidedDemoModal';
import { LimitationsModal } from './components/LimitationsModal';
import { AlertCircle, CheckCircle2, X } from 'lucide-react';

const STORAGE_KEY_CASE = 'dsct_forensics_active_case_id';
const STORAGE_KEY_ENTITIES = 'dsct_forensics_entities';
const STORAGE_KEY_RELATIONS = 'dsct_forensics_relations';
const STORAGE_KEY_CASES_LIST = 'dsct_forensics_cases_list';

function normalizeEntityIdClient(raw: string): string {
  return String(raw || '')
    .trim()
    .replace(/[\s|]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 100);
}

export default function App() {
  const [currentUser, setCurrentUser] = useState<User>(() => getStoredUser());
  const [rbacNotice, setRbacNotice] = useState<string | null>(null);
  const [verificationToast, setVerificationToast] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  useEffect(() => {
    if (!rbacNotice) return;
    const t = window.setTimeout(() => setRbacNotice(null), 5000);
    return () => window.clearTimeout(t);
  }, [rbacNotice]);

  useEffect(() => {
    if (!verificationToast) return;
    const t = window.setTimeout(() => setVerificationToast(null), 7000);
    return () => window.clearTimeout(t);
  }, [verificationToast]);

  // Complete single-use email verification when arriving from a verification email link (?verify_token=...)
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const verifyToken = params.get('verify_token');
    const verifyError = params.get('verify_error');
    if (!verifyToken && !verifyError) return;

    // Clean query string immediately so reloads do not replay the single-use token
    window.history.replaceState({}, '', window.location.pathname);

    if (verifyError) {
      setVerificationToast({
        type: 'error',
        message: 'Verification link is missing a token. Request a new verification email from your Account Profile.',
      });
      return;
    }

    if (verifyToken) {
      verifyEmailToken(verifyToken).then((res) => {
        setVerificationToast({
          type: res.success ? 'success' : 'error',
          message: res.message,
        });
      });
    }
  }, []);

  // Keep React user state synchronized with in-memory session lifecycle (login, logout, expiration)
  useEffect(() => {
    const unsubscribe = subscribeSessionChange((evt) => {
      setCurrentUser(evt.user);
      if (evt.reason === 'expired') {
        setRbacNotice('Your session expired. Switched to read-only Guest Viewer—sign in again to make changes.');
      }
    });
    // Restore valid HttpOnly session cookie across reloads without triggering 401 console errors for guests
    void restoreSessionFromServer();
    return unsubscribe;
  }, []);

  // Keep Google / Firebase Auth synchronized cleanly without stale roles
  useEffect(() => {
    const unsubscribe = subscribeFirebaseAuth((fbUser) => {
      if (fbUser) {
        ensureUserProfile(fbUser)
          .then((profile) => {
            setFirebaseSessionUser(profile);
          })
          .catch((err) => {
            console.warn('Firebase profile sync note:', err);
          });
      } else if (getAuthProvider() === 'firebase') {
        clearSession('logout');
      }
    });
    return unsubscribe;
  }, []);

  const [cases, setCases] = useState<CaseStudy[]>(() => {
    const saved = localStorage.getItem(STORAGE_KEY_CASES_LIST);
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      } catch {}
    }
    return DEFAULT_CASES;
  });

  // Load active case from local storage or default
  const [activeCaseId, setActiveCaseId] = useState<string>(() => {
    return localStorage.getItem(STORAGE_KEY_CASE) || DEFAULT_CASES[0].id;
  });

  const [entities, setEntities] = useState<EvidenceEntity[]>(() => {
    const saved = localStorage.getItem(STORAGE_KEY_ENTITIES);
    if (saved) {
      try { return JSON.parse(saved); } catch {}
    }
    return DEFAULT_CASES[0].entities;
  });

  const [relations, setRelations] = useState<EvidenceRelation[]>(() => {
    const saved = localStorage.getItem(STORAGE_KEY_RELATIONS);
    if (saved) {
      try { return JSON.parse(saved); } catch {}
    }
    return DEFAULT_CASES[0].relations;
  });

  const [logsText, setLogsText] = useState<string>(() => {
    const active = cases.find((c) => c.id === activeCaseId) || DEFAULT_CASES.find((c) => c.id === activeCaseId);
    return active ? active.sampleLogs : DEFAULT_CASES[0].sampleLogs;
  });

  // Active view tab
  const [activeTab, setActiveTab] = useState<ActiveTab>('graph');
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [aiExplainSeed, setAiExplainSeed] = useState<AiExplainRequestSeed | null>(null);
  const [activeGraphPath, setActiveGraphPath] = useState<ActiveGraphPathContext | null>(null);
  const [graphFocusPath, setGraphFocusPath] = useState<{
    source: string;
    target?: string;
    nonce: number;
  } | null>(null);
  const [dsctHighlight, setDsctHighlight] = useState<DsctGraphHighlight | null>(null);
  const [relationsContext, setRelationsContext] = useState<RelationsLiveContext>({
    subTab: 'warshall',
    stepIdx: 0,
    relationMode: 'case',
  });
  const [sqlContext, setSqlContext] = useState<SqlDbLiveContext>({
    comparison: null,
    benchmark: null,
  });

  // DSCT Unit State
  const [dfaSequence, setDfaSequence] = useState<string>('s a l e x');
  const [cfgLine, setCfgLine] = useState<string>(
    '2026-03-24T14:32:00 [ALERT] user:alice accessed file:passwords.kdbx | ip=192.168.1.105'
  );
  const [pdaInput, setPdaInput] = useState<string>('{ [ ( payload.kdbx ) ] }');

  // Mathematical Analysis State
  const [dsctData, setDsctData] = useState<DSCTAnalysisResponse | null>(null);
  const [engineStatus, setEngineStatus] = useState<string>('Initializing DSCT Engine...');

  // Modals & Drawers State
  const [isReportOpen, setIsReportOpen] = useState<boolean>(false);
  const [isAuthOpen, setIsAuthOpen] = useState<boolean>(false);
  const [isProfileOpen, setIsProfileOpen] = useState<boolean>(false);
  const [isCaseDashboardOpen, setIsCaseDashboardOpen] = useState<boolean>(false);
  const [caseDashboardCreateMode, setCaseDashboardCreateMode] = useState<boolean>(false);
  const [isAuditOpen, setIsAuditOpen] = useState<boolean>(false);
  const [isTestsOpen, setIsTestsOpen] = useState<boolean>(false);
  const [isDemoOpen, setIsDemoOpen] = useState<boolean>(false);
  const [isLimitationsOpen, setIsLimitationsOpen] = useState<boolean>(false);
  const [dbDataVersion, setDbDataVersion] = useState<number>(0);

  // Refs to prevent stale React closures during rapid entity+path mutations and prevent async races
  const latestStateRef = useRef({
    activeCaseId,
    entities,
    relations,
    logsText,
    cases,
  });
  latestStateRef.current = { activeCaseId, entities, relations, logsText, cases };

  const hasUserMutatedRef = useRef<boolean>(false);
  const dsctRequestSeqRef = useRef<number>(0);

  // Hydrate cases authoritatively from SQLite on initial mount so UI stays synchronized with forensics.db
  useEffect(() => {
    let cancelled = false;
    const hydrateCasesFromSqlite = async () => {
      const res = await fetchCasesFromServer();
      if (cancelled || hasUserMutatedRef.current || !res.success || !res.cases || res.cases.length === 0) return;

      const serverCases: CaseStudy[] = res.cases.map((c) => ({
        id: c.id,
        title: c.title,
        incidentType: c.incidentType,
        description: c.description,
        sampleLogs: c.sampleLogs || '',
        entities: Array.isArray(c.entities) ? c.entities : [],
        relations: Array.isArray(c.relations) ? c.relations : [],
      }));

      setCases(serverCases);
      const savedId = localStorage.getItem(STORAGE_KEY_CASE);
      const matched = serverCases.find((c) => c.id === savedId) || serverCases[0];
      if (matched) {
        latestStateRef.current = {
          activeCaseId: matched.id,
          entities: matched.entities,
          relations: matched.relations,
          logsText: matched.sampleLogs || '',
          cases: serverCases,
        };
        setActiveCaseId(matched.id);
        setEntities(matched.entities);
        setRelations(matched.relations);
        setLogsText(matched.sampleLogs || '');
      }
      setDbDataVersion((v) => v + 1);
    };

    void hydrateCasesFromSqlite();
    return () => {
      cancelled = true;
    };
  }, []);

  // Save state to LocalStorage
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_CASE, activeCaseId);
      localStorage.setItem(STORAGE_KEY_ENTITIES, JSON.stringify(entities));
      localStorage.setItem(STORAGE_KEY_RELATIONS, JSON.stringify(relations));
      localStorage.setItem(STORAGE_KEY_CASES_LIST, JSON.stringify(cases));
    } catch {}
  }, [activeCaseId, entities, relations, cases]);

  // Explicit atomic persistence helper for entity/relation/log mutations (server-enforced RBAC + SQLite + non-blocking Firestore mirror)
  const persistCaseMutation = useCallback(
    async (
      caseId: string,
      nextEntities: EvidenceEntity[],
      nextRelations: EvidenceRelation[],
      nextLogs?: string,
      opts?: { strictRelations?: boolean }
    ): Promise<{ ok: boolean; error?: string; entities?: EvidenceEntity[]; relations?: EvidenceRelation[] }> => {
      const snapshot = latestStateRef.current;
      const targetCase = snapshot.cases.find((c) => c.id === caseId) || {
        id: caseId,
        title: 'Forensic Case',
        description: '',
        incidentType: 'Digital Forensic Investigation',
        sampleLogs: snapshot.logsText,
      };
      const resolvedLogs = nextLogs !== undefined ? nextLogs : targetCase.sampleLogs ?? snapshot.logsText;

      // Firebase-authenticated Investigator/Admin without a SQLite Bearer token: keep local state + best-effort Firestore sync
      if (getAuthProvider() === 'firebase' && !getStoredToken()) {
        if (currentUser.role === 'viewer') {
          const msg = 'Forbidden (HTTP 403): Viewer role has read-only permissions and cannot modify evidence.';
          setRbacNotice(msg);
          return { ok: false, error: msg };
        }
        void syncCaseHeaderToFirestoreSafe({
          id: caseId,
          title: targetCase.title,
          description: targetCase.description,
          incidentType: targetCase.incidentType,
        });
        return { ok: true, entities: nextEntities, relations: nextRelations };
      }

      const res = await syncCaseToServer({
        case_id: caseId,
        case_name: targetCase.title,
        description: targetCase.description,
        incident_type: targetCase.incidentType,
        sample_logs: resolvedLogs,
        entities: nextEntities,
        relations: nextRelations,
        strict_relations: Boolean(opts?.strictRelations),
      });

      if (!res.success) {
        const errMsg = res.message || 'Unable to save evidence changes to SQLite.';
        if (res.forbidden || res.expired) {
          setRbacNotice(errMsg);
        }
        return { ok: false, error: errMsg };
      }

      setDbDataVersion((v) => v + 1);
      // Best-effort non-blocking cloud mirror (never affects SQLite)
      void syncCaseHeaderToFirestoreSafe({
        id: caseId,
        title: targetCase.title,
        description: targetCase.description,
        incidentType: targetCase.incidentType,
      });

      return {
        ok: true,
        entities: (res.entities as EvidenceEntity[]) || nextEntities,
        relations: (res.relations as EvidenceRelation[]) || nextRelations,
      };
    },
    [currentUser.role]
  );

  // Run full DSCT calculation (invoking Python backend through server.ts with monotonic sequence guard)
  const computeDSCT = useCallback(
    async (
      currentEntities: EvidenceEntity[],
      currentRelations: EvidenceRelation[],
      opts?: {
        dfaSeq?: string;
        logs?: string;
        cfg?: string;
        pda?: string;
      }
    ) => {
      const requestSeq = ++dsctRequestSeqRef.current;
      try {
        const response = await requestDSCTAnalysis(currentEntities, currentRelations, {
          dfaSequence: opts?.dfaSeq || dfaSequence,
          logsText: opts?.logs !== undefined ? opts.logs : logsText,
          cfgLine: opts?.cfg || cfgLine,
          pdaInput: opts?.pda || pdaInput,
        });
        if (requestSeq !== dsctRequestSeqRef.current) return;
        setDsctData(response);
        setEngineStatus(response.engine || 'Python DSCT v3.0 Active');
      } catch (err: any) {
        if (requestSeq !== dsctRequestSeqRef.current) return;
        console.error('Error executing DSCT mathematical analysis:', err);
        setEngineStatus('DSCT Hybrid Active');
      }
    },
    [dfaSequence, logsText, cfgLine, pdaInput]
  );

  // Initial and reactive DSCT mathematical calculation (never triggers unintended DB overwrites)
  useEffect(() => {
    void computeDSCT(entities, relations);
  }, [entities, relations, activeCaseId, computeDSCT]);

  // Handle Case Switching
  const handleSelectCase = (caseId: string) => {
    const selected = latestStateRef.current.cases.find((c) => c.id === caseId);
    if (!selected) return;

    hasUserMutatedRef.current = true;
    latestStateRef.current = {
      ...latestStateRef.current,
      activeCaseId: caseId,
      entities: selected.entities,
      relations: selected.relations,
      logsText: selected.sampleLogs || '',
    };
    setActiveCaseId(caseId);
    setEntities(selected.entities);
    setRelations(selected.relations);
    setLogsText(selected.sampleLogs || '');
    setSelectedEntityId(null);
    setActiveGraphPath(null);
    setGraphFocusPath(null);
    setDsctHighlight(null);
    setIsCaseDashboardOpen(false);

    postAuditLog(
      caseId,
      'SWITCH_CASE',
      'case',
      caseId,
      `Switched investigation context to: ${selected.title}`
    );
  };

  // Navigate directly to the Evidence Graph focused on a specific source (and optional target) path
  const handleViewPathOnGraph = (sourceId: string, targetId?: string) => {
    setGraphFocusPath({
      source: sourceId,
      target: targetId,
      nonce: Date.now(),
    });
    setSelectedEntityId(sourceId);
    setActiveTab('graph');
  };

  // Open Case Dashboard / New Case triggers
  const openCaseDashboard = () => {
    setCaseDashboardCreateMode(false);
    setIsCaseDashboardOpen(true);
  };

  const openNewCaseModal = () => {
    setCaseDashboardCreateMode(true);
    setIsCaseDashboardOpen(true);
  };

  // Create New Case (server-persisted via POST /api/db/cases with authoritative server-side RBAC)
  const handleCreateCase = async (
    newCaseData: CreateCaseInput
  ): Promise<{ ok: boolean; error?: string }> => {
    let createdCase: CaseStudy;

    if (getAuthProvider() === 'firebase' && !getStoredToken()) {
      if (currentUser.role === 'viewer') {
        const msg = 'Forbidden (HTTP 403): Viewer role has read-only permissions and cannot create new cases.';
        setRbacNotice(msg);
        return { ok: false, error: msg };
      }
      const newId = `case_${Date.now()}`;
      createdCase = {
        id: newId,
        title: newCaseData.title,
        incidentType: newCaseData.incidentType,
        description: newCaseData.description,
        sampleLogs: newCaseData.sampleLogs,
        entities: newCaseData.entities,
        relations: newCaseData.relations,
      };
    } else {
      const res = await createCaseOnServer({
        title: newCaseData.title,
        incidentType: newCaseData.incidentType,
        description: newCaseData.description,
        sampleLogs: newCaseData.sampleLogs,
        entities: newCaseData.entities,
        relations: newCaseData.relations,
      });

      if (!res.success || !res.caseData) {
        const errMsg = res.message || 'Unable to create forensic case.';
        if (res.forbidden || res.expired) {
          setRbacNotice(errMsg);
        }
        return { ok: false, error: errMsg };
      }

      createdCase = {
        id: res.caseData.id,
        title: res.caseData.title,
        incidentType: res.caseData.incidentType,
        description: res.caseData.description,
        sampleLogs: res.caseData.sampleLogs || '',
        entities: res.caseData.entities || [],
        relations: res.caseData.relations || [],
      };
    }

    hasUserMutatedRef.current = true;
    const nextCases = [createdCase, ...latestStateRef.current.cases];
    latestStateRef.current = {
      activeCaseId: createdCase.id,
      entities: createdCase.entities,
      relations: createdCase.relations,
      logsText: createdCase.sampleLogs,
      cases: nextCases,
    };
    setCases(nextCases);
    setActiveCaseId(createdCase.id);
    setEntities(createdCase.entities);
    setRelations(createdCase.relations);
    setLogsText(createdCase.sampleLogs);
    setSelectedEntityId(null);
    setActiveGraphPath(null);
    setGraphFocusPath(null);
    setDsctHighlight(null);
    setActiveTab('graph');
    setIsCaseDashboardOpen(false);
    setIsReportOpen(false);
    setCaseDashboardCreateMode(false);
    setDbDataVersion((v) => v + 1);
    void syncCaseHeaderToFirestoreSafe({
      id: createdCase.id,
      title: createdCase.title,
      description: createdCase.description,
      incidentType: createdCase.incidentType,
    });
    setVerificationToast({
      type: 'success',
      message: `Created forensic case "${createdCase.title}" (${createdCase.entities.length} entities, ${createdCase.relations.length} links) and built the Evidence Graph.`,
    });

    return { ok: true };
  };

  // Clone Case (server-persisted via POST /api/db/cases/:id/clone — enforces server-side RBAC HTTP 403)
  const handleCloneCase = async (
    sourceCase: CaseStudy
  ): Promise<{ ok: boolean; error?: string }> => {
    const res = await cloneCaseOnServer(sourceCase.id, {
      title: sourceCase.title,
      incidentType: sourceCase.incidentType,
      description: sourceCase.description,
      sampleLogs: sourceCase.sampleLogs,
      entities: sourceCase.entities,
      relations: sourceCase.relations,
    });

    if (!res.success || !res.caseData) {
      const errMsg = res.message || 'Unable to clone forensic case.';
      if (res.forbidden || res.expired) {
        setRbacNotice(errMsg);
      }
      return { ok: false, error: errMsg };
    }

    const cloned: CaseStudy = {
      id: res.caseData.id,
      title: res.caseData.title,
      incidentType: res.caseData.incidentType,
      description: res.caseData.description,
      sampleLogs: res.caseData.sampleLogs || '',
      entities: res.caseData.entities || [],
      relations: res.caseData.relations || [],
    };

    hasUserMutatedRef.current = true;
    const nextCases = [cloned, ...latestStateRef.current.cases];
    latestStateRef.current = {
      activeCaseId: cloned.id,
      entities: cloned.entities,
      relations: cloned.relations,
      logsText: cloned.sampleLogs,
      cases: nextCases,
    };
    setCases(nextCases);
    setActiveCaseId(cloned.id);
    setEntities(cloned.entities);
    setRelations(cloned.relations);
    setLogsText(cloned.sampleLogs);
    setSelectedEntityId(null);
    setActiveGraphPath(null);
    setGraphFocusPath(null);
    setDsctHighlight(null);
    setDbDataVersion((v) => v + 1);
    setVerificationToast({
      type: 'success',
      message: `Cloned case into "${cloned.title}" (${cloned.entities.length} entities, ${cloned.relations.length} links).`,
    });
    return { ok: true };
  };

  // Delete Case (server-persisted via DELETE /api/db/cases/:id — enforces server-side RBAC HTTP 403)
  const handleDeleteCase = async (
    targetCase: CaseStudy
  ): Promise<{ ok: boolean; error?: string }> => {
    if (cases.length <= 1) {
      return { ok: false, error: 'Cannot delete the last remaining forensic case.' };
    }

    const res = await deleteCaseOnServer(targetCase.id, targetCase.title);
    if (!res.success) {
      const errMsg = res.message || 'Unable to delete forensic case.';
      if (res.forbidden || res.expired) {
        setRbacNotice(errMsg);
      }
      return { ok: false, error: errMsg };
    }

    hasUserMutatedRef.current = true;
    const remaining = latestStateRef.current.cases.filter((c) => c.id !== targetCase.id);
    setCases(remaining);

    if (latestStateRef.current.activeCaseId === targetCase.id && remaining.length > 0) {
      const fallback = remaining[0];
      latestStateRef.current = {
        activeCaseId: fallback.id,
        entities: fallback.entities,
        relations: fallback.relations,
        logsText: fallback.sampleLogs || '',
        cases: remaining,
      };
      setActiveCaseId(fallback.id);
      setEntities(fallback.entities);
      setRelations(fallback.relations);
      setLogsText(fallback.sampleLogs || '');
      setSelectedEntityId(null);
      setActiveGraphPath(null);
      setGraphFocusPath(null);
      setDsctHighlight(null);
    } else {
      latestStateRef.current = {
        ...latestStateRef.current,
        cases: remaining,
      };
    }

    setDbDataVersion((v) => v + 1);
    setVerificationToast({
      type: 'success',
      message: `Deleted forensic case "${targetCase.title}".`,
    });
    return { ok: true };
  };

  // Safe Server-Enforced Demo Data Seed / Reset (Investigator/Admin only; returns HTTP 403 for Viewer/Guest)
  const handleSeedDemoData = async (): Promise<{ ok: boolean; message?: string; error?: string }> => {
    const res = await seedDemoDataOnServer();
    if (!res.success || !res.restoredCases) {
      const errMsg = res.message || 'Unable to restore demo forensic data.';
      if (res.forbidden || res.expired) {
        setRbacNotice(errMsg);
      }
      return { ok: false, error: errMsg };
    }

    const restoredList: CaseStudy[] = res.restoredCases.map((c) => ({
      id: c.id,
      title: c.title,
      incidentType: c.incidentType,
      description: c.description,
      sampleLogs: c.sampleLogs || '',
      entities: c.entities || [],
      relations: c.relations || [],
    }));
    const restoredById = new Map(restoredList.map((c) => [c.id, c]));

    // Re-hydrate authoritatively from SQLite so custom cases + restored demo cases match forensics.db 1:1
    const fullRes = await fetchCasesFromServer();
    if (fullRes.success && fullRes.cases && fullRes.cases.length > 0) {
      const hydrated: CaseStudy[] = fullRes.cases.map((c) => ({
        id: c.id,
        title: c.title,
        incidentType: c.incidentType,
        description: c.description,
        sampleLogs: c.sampleLogs || '',
        entities: Array.isArray(c.entities) ? c.entities : [],
        relations: Array.isArray(c.relations) ? c.relations : [],
      }));
      setCases(hydrated);
      const activeAfter = hydrated.find((c) => c.id === activeCaseId) || hydrated[0];
      if (activeAfter) {
        setActiveCaseId(activeAfter.id);
        setEntities(activeAfter.entities);
        setRelations(activeAfter.relations);
        setLogsText(activeAfter.sampleLogs || '');
        setSelectedEntityId(null);
        setActiveGraphPath(null);
        setDsctHighlight(null);
      }
    } else {
      setCases((prev) => {
        const preservedCustom = prev.filter((c) => !restoredById.has(c.id));
        return [...preservedCustom, ...restoredList];
      });
      const refreshedActive = restoredById.get(activeCaseId);
      if (refreshedActive) {
        setEntities(refreshedActive.entities);
        setRelations(refreshedActive.relations);
        setLogsText(refreshedActive.sampleLogs || '');
        setSelectedEntityId(null);
        setActiveGraphPath(null);
        setDsctHighlight(null);
      }
    }

    setDbDataVersion((v) => v + 1);
    setVerificationToast({
      type: 'success',
      message: res.message,
    });
    return { ok: true, message: res.message };
  };

  // Export Case Snapshot (JSON or CSV) with authoritative SQLite Audit Trail logging
  const handleExportCaseSnapshot = (targetCase: CaseStudy, format: 'json' | 'csv' = 'json') => {
    const isActive = targetCase.id === activeCaseId;
    const resolvedCase: CaseStudy = isActive
      ? {
          ...targetCase,
          entities,
          relations,
          sampleLogs: logsText,
        }
      : targetCase;

    const exportOpts = {
      targetCase: resolvedCase,
      currentUser,
      isActiveCase: isActive,
      dsctData: isActive ? dsctData : null,
      engineStatus,
      activeTab,
      activeGraphPath: isActive ? activeGraphPath : null,
      dfaSequence,
      cfgLine,
      pdaInput,
    };

    const summary =
      format === 'csv'
        ? downloadCaseCsvSnapshot(exportOpts)
        : downloadCaseJsonSnapshot(exportOpts);

    void recordCaseExportAudit({
      caseId: resolvedCase.id,
      caseTitle: resolvedCase.title,
      format,
      filename: summary.filename,
      entityCount: summary.entityCount,
      relationCount: summary.relationCount,
      indirectPathCount: summary.indirectPathCount,
      includesDsctContext: summary.includesDsctContext,
    });

    setVerificationToast({
      type: 'success',
      message: `Exported ${format.toUpperCase()} snapshot "${summary.filename}" (${summary.entityCount} entities, ${summary.relationCount} links${summary.includesDsctContext ? ' + DSCT context' : ''}) and logged to Audit Trail.`,
    });
  };

  // Real Server-Authenticated Quick Demo Role Switcher
  const handleQuickSwitchRole = async (target: DemoRoleTarget) => {
    if (target === 'guest' || getAuthProvider() === 'firebase') {
      await signOutFirebase().catch(() => {});
    }
    const res = await switchDemoRoleAccount(target);
    if (res.error) {
      setRbacNotice(res.error);
      return;
    }
    if (res.user) {
      setCurrentUser(res.user);
      setVerificationToast({
        type: 'success',
        message:
          target === 'guest'
            ? 'Switched to read-only Guest Viewer (unauthenticated — write actions return HTTP 403).'
            : `Authenticated as ${res.user.name} (${res.user.role.toUpperCase()}).`,
      });
    }
  };

  // DSCT Units 1-6 -> Evidence Graph Highlight Integration
  const handleHighlightOnGraph = (highlight: DsctGraphHighlight) => {
    setDsctHighlight(highlight);
    setActiveTab('graph');
  };

  // Add Entity — with optional atomic initial directed path (persisted together in one SQLite transaction)
  const handleAddEntity = async (
    entity: EvidenceEntity,
    initialLink?: InitialEntityLinkInput
  ): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const normalizedId = normalizeEntityIdClient(entity.id || entity.name);
    if (!normalizedId) {
      const msg = 'Entity ID cannot be empty.';
      setRbacNotice(msg);
      return { ok: false, error: msg };
    }

    if (curEntities.some((e) => e.id.toLowerCase() === normalizedId.toLowerCase())) {
      const msg = `Entity ID "${normalizedId}" already exists in this case.`;
      setRbacNotice(msg);
      return { ok: false, error: msg };
    }

    const normalizedEntity: EvidenceEntity = {
      ...entity,
      id: normalizedId,
      name: (entity.name || normalizedId).trim(),
      description: (entity.description || '').trim(),
    };

    let linkedRelation: EvidenceRelation | undefined;
    if (initialLink && initialLink.peerEntityId) {
      const peer = curEntities.find(
        (e) => e.id.toLowerCase() === initialLink.peerEntityId.trim().toLowerCase()
      );
      if (!peer) {
        const msg = `Connected entity "${initialLink.peerEntityId}" was not found in the active case.`;
        setRbacNotice(msg);
        return { ok: false, error: msg };
      }
      const cleanLabel = (initialLink.label || '').trim();
      if (!cleanLabel) {
        const msg = 'Relationship predicate is required when connecting an initial path.';
        setRbacNotice(msg);
        return { ok: false, error: msg };
      }
      const sourceId = initialLink.direction === 'incoming' ? peer.id : normalizedEntity.id;
      const targetId = initialLink.direction === 'incoming' ? normalizedEntity.id : peer.id;
      if (sourceId === targetId) {
        const msg = 'Source and target entities must be distinct.';
        setRbacNotice(msg);
        return { ok: false, error: msg };
      }
      linkedRelation = {
        id: `rel_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        source: sourceId,
        target: targetId,
        label: cleanLabel,
        timestamp: new Date().toISOString(),
        confidence: 0.95,
      };
    }

    const nextEntities = [...curEntities, normalizedEntity];
    const nextRelations = linkedRelation ? [...curRelations, linkedRelation] : curRelations;

    const saved = await persistCaseMutation(curCaseId, nextEntities, nextRelations, undefined, {
      strictRelations: Boolean(linkedRelation),
    });
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || nextEntities;
    const syncedRelations = saved.relations || nextRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);

    const savedEntity =
      syncedEntities.find((e) => e.id.toLowerCase() === normalizedEntity.id.toLowerCase()) ||
      normalizedEntity;
    const savedRelation = linkedRelation
      ? syncedRelations.find(
          (r) =>
            r.id === linkedRelation!.id ||
            (r.source === linkedRelation!.source &&
              r.target === linkedRelation!.target &&
              r.label.toLowerCase() === linkedRelation!.label.toLowerCase())
        ) || linkedRelation
      : undefined;

    postAuditLog(
      curCaseId,
      'ADD_ENTITY',
      savedEntity.type,
      savedEntity.id,
      savedRelation
        ? `Created entity ${savedEntity.name} (${savedEntity.id}) and linked ${savedRelation.source} --[${savedRelation.label}]--> ${savedRelation.target}`
        : `Created entity ${savedEntity.name} (${savedEntity.id})`
    );
    if (savedRelation) {
      postAuditLog(
        curCaseId,
        'ADD_RELATION',
        'relation',
        savedRelation.id,
        `Linked ${savedRelation.source} --[${savedRelation.label}]--> ${savedRelation.target}`
      );
    }

    setVerificationToast({
      type: 'success',
      message: savedRelation
        ? `Saved ${savedEntity.type} "${savedEntity.name}" and connected ${savedRelation.source} → ${savedRelation.target} (${savedRelation.label}).`
        : `Saved ${savedEntity.type} "${savedEntity.name}" (${savedEntity.id}) to SQLite.`,
    });

    return { ok: true, entityId: savedEntity.id, relation: savedRelation };
  };

  // Update Entity (persisted atomically to SQLite with server-side RBAC enforcement)
  const handleUpdateEntity = async (
    originalId: string,
    updated: EvidenceEntity
  ): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const nextEntities = curEntities.map((e) => (e.id === originalId ? updated : e));
    const saved = await persistCaseMutation(curCaseId, nextEntities, curRelations);
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || nextEntities;
    const syncedRelations = saved.relations || curRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);
    postAuditLog(
      curCaseId,
      'UPDATE_ENTITY',
      updated.type,
      updated.id,
      `Updated entity ${updated.id} (${updated.name})`
    );
    return { ok: true, entityId: updated.id };
  };

  // Delete Entity (cascades attached relations and persists atomically to SQLite)
  const handleDeleteEntity = async (id: string): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const nextEntities = curEntities.filter((e) => e.id !== id);
    const nextRelations = curRelations.filter((r) => r.source !== id && r.target !== id);
    const saved = await persistCaseMutation(curCaseId, nextEntities, nextRelations);
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || nextEntities;
    const syncedRelations = saved.relations || nextRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);
    if (selectedEntityId === id) setSelectedEntityId(null);
    postAuditLog(curCaseId, 'DELETE_ENTITY', 'entity', id, `Removed evidence entity ${id}`);
    return { ok: true };
  };

  // Add Relation (persisted atomically to SQLite with strict endpoint validation & preserved snake_case predicate)
  const handleAddRelation = async (relation: EvidenceRelation): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const sourceEntity = curEntities.find(
      (e) => e.id.toLowerCase() === String(relation.source || '').trim().toLowerCase()
    );
    const targetEntity = curEntities.find(
      (e) => e.id.toLowerCase() === String(relation.target || '').trim().toLowerCase()
    );
    if (!sourceEntity || !targetEntity) {
      const msg = `Cannot connect path: ${
        !sourceEntity ? `source "${relation.source}"` : `target "${relation.target}"`
      } does not exist in the active case.`;
      setRbacNotice(msg);
      return { ok: false, error: msg };
    }
    if (sourceEntity.id === targetEntity.id) {
      const msg = 'Source and target entities must be distinct.';
      setRbacNotice(msg);
      return { ok: false, error: msg };
    }
    const cleanLabel = String(relation.label || '').trim();
    if (!cleanLabel) {
      const msg = 'Relationship predicate is required.';
      setRbacNotice(msg);
      return { ok: false, error: msg };
    }

    const normalizedRelation: EvidenceRelation = {
      ...relation,
      id: relation.id || `rel_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      source: sourceEntity.id,
      target: targetEntity.id,
      label: cleanLabel,
      timestamp: relation.timestamp || new Date().toISOString(),
      confidence: typeof relation.confidence === 'number' ? relation.confidence : 0.95,
    };

    const nextRelations = [...curRelations, normalizedRelation];
    const saved = await persistCaseMutation(curCaseId, curEntities, nextRelations, undefined, {
      strictRelations: true,
    });
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || curEntities;
    const syncedRelations = saved.relations || nextRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);

    const savedRel =
      syncedRelations.find((r) => r.id === normalizedRelation.id) || normalizedRelation;
    postAuditLog(
      curCaseId,
      'ADD_RELATION',
      'relation',
      savedRel.id,
      `Linked ${savedRel.source} --[${savedRel.label}]--> ${savedRel.target}`
    );
    setVerificationToast({
      type: 'success',
      message: `Connected directed path ${savedRel.source} → ${savedRel.target} (${savedRel.label}).`,
    });
    return { ok: true, relation: savedRel };
  };

  // Update Relation (persisted atomically to SQLite with strict endpoint validation)
  const handleUpdateRelation = async (updated: EvidenceRelation): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const nextRelations = curRelations.map((r) => (r.id === updated.id ? updated : r));
    const saved = await persistCaseMutation(curCaseId, curEntities, nextRelations, undefined, {
      strictRelations: true,
    });
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || curEntities;
    const syncedRelations = saved.relations || nextRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);
    postAuditLog(
      curCaseId,
      'UPDATE_RELATION',
      'relation',
      updated.id,
      `Updated link ${updated.source} --[${updated.label}]--> ${updated.target}`
    );
    return { ok: true, relation: updated };
  };

  // Delete Relation (persisted atomically to SQLite)
  const handleDeleteRelation = async (id: string): Promise<DbMutationResult> => {
    hasUserMutatedRef.current = true;
    const {
      activeCaseId: curCaseId,
      entities: curEntities,
      relations: curRelations,
      cases: curCases,
    } = latestStateRef.current;

    const nextRelations = curRelations.filter((r) => r.id !== id);
    const saved = await persistCaseMutation(curCaseId, curEntities, nextRelations);
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || curEntities;
    const syncedRelations = saved.relations || nextRelations;
    const updatedCases = curCases.map((c) =>
      c.id === curCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
    );
    latestStateRef.current = {
      ...latestStateRef.current,
      entities: syncedEntities,
      relations: syncedRelations,
      cases: updatedCases,
    };
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases(updatedCases);
    postAuditLog(curCaseId, 'DELETE_RELATION', 'relation', id, `Deleted edge ${id}`);
    return { ok: true };
  };

  // Import Case from JSON (persisted cleanly into SQLite as a new case or active-case update)
  const handleImportCaseJson = async (importedCase: {
    entities: EvidenceEntity[];
    relations: EvidenceRelation[];
    title?: string;
  }): Promise<{ ok: boolean; error?: string; message?: string }> => {
    if (!Array.isArray(importedCase.entities) || !Array.isArray(importedCase.relations)) {
      return { ok: false, error: 'Imported JSON must contain entities and relations arrays.' };
    }

    if (importedCase.title && importedCase.title.trim().length >= 3) {
      const created = await handleCreateCase({
        title: importedCase.title.trim().slice(0, 120),
        incidentType: 'Imported Forensic File',
        description: 'Imported investigative evidence case from structured JSON.',
        sampleLogs: '',
        entities: importedCase.entities,
        relations: importedCase.relations,
      });
      if (!created.ok) {
        return { ok: false, error: created.error };
      }
      return {
        ok: true,
        message: `Created SQLite case "${importedCase.title.trim()}" with ${importedCase.entities.length} entities and ${importedCase.relations.length} relations.`,
      };
    }

    const saved = await persistCaseMutation(activeCaseId, importedCase.entities, importedCase.relations);
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || importedCase.entities;
    const syncedRelations = saved.relations || importedCase.relations;
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases((prevCases) =>
      prevCases.map((c) =>
        c.id === activeCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
      )
    );
    postAuditLog(
      activeCaseId,
      'IMPORT_JSON',
      'case_file',
      activeCaseId,
      `Imported ${syncedEntities.length} entities and ${syncedRelations.length} relations into active case`
    );
    return {
      ok: true,
      message: `Synced ${syncedEntities.length} entities and ${syncedRelations.length} relations into SQLite.`,
    };
  };

  // Batch CSV Relations Import (auto-registers missing entity nodes & persists atomically in one SQLite transaction)
  const handleImportCsvRelations = async (
    rows: Array<{ source: string; target: string; label: string }>
  ): Promise<{ ok: boolean; error?: string; message?: string }> => {
    const existingIds = new Set(entities.map((e) => e.id));
    const newEntities: EvidenceEntity[] = [];
    const newRelations: EvidenceRelation[] = [];

    for (let idx = 0; idx < rows.length; idx++) {
      const row = rows[idx];
      const src = row.source.trim().replace(/\s+/g, '_');
      const dst = row.target.trim().replace(/\s+/g, '_');
      const label = row.label.trim();
      if (!src || !dst || !label || src === dst) continue;

      if (!existingIds.has(src)) {
        existingIds.add(src);
        newEntities.push({ id: src, name: src, type: 'file', description: 'Imported from CSV relation row' });
      }
      if (!existingIds.has(dst)) {
        existingIds.add(dst);
        newEntities.push({ id: dst, name: dst, type: 'file', description: 'Imported from CSV relation row' });
      }
      newRelations.push({
        id: `rel_csv_${Date.now()}_${idx}_${Math.random().toString(36).slice(2, 6)}`,
        source: src,
        target: dst,
        label,
        confidence: 0.9,
      });
    }

    const nextEntities = [...entities, ...newEntities];
    const nextRelations = [...relations, ...newRelations];
    const saved = await persistCaseMutation(activeCaseId, nextEntities, nextRelations);
    if (!saved.ok) {
      return { ok: false, error: saved.error };
    }

    const syncedEntities = saved.entities || nextEntities;
    const syncedRelations = saved.relations || nextRelations;
    setEntities(syncedEntities);
    setRelations(syncedRelations);
    setCases((prevCases) =>
      prevCases.map((c) =>
        c.id === activeCaseId ? { ...c, entities: syncedEntities, relations: syncedRelations } : c
      )
    );
    postAuditLog(
      activeCaseId,
      'IMPORT_CSV',
      'relation_batch',
      activeCaseId,
      `Imported ${newRelations.length} CSV relations (+${newEntities.length} auto-registered entities) into SQLite`
    );
    return {
      ok: true,
      message: `Persisted ${newRelations.length} relations${newEntities.length > 0 ? ` and ${newEntities.length} new entities` : ''} from CSV into SQLite.`,
    };
  };

  // Update Logs
  const handleUpdateLogs = (newLogs: string) => {
    setLogsText(newLogs);
    setCases((prevCases) =>
      prevCases.map((c) => (c.id === activeCaseId ? { ...c, sampleLogs: newLogs } : c))
    );
    void computeDSCT(entities, relations, { logs: newLogs });
    if (getStoredToken() && currentUser.role !== 'viewer') {
      void persistCaseMutation(activeCaseId, entities, relations, newLogs);
    }
  };

  // Run DFA
  const handleRunDfaSequence = (seq: string) => {
    setDfaSequence(seq);
    computeDSCT(entities, relations, { dfaSeq: seq });
  };

  // Parse CFG
  const handleParseCfgLine = (line: string) => {
    setCfgLine(line);
    computeDSCT(entities, relations, { cfg: line });
  };

  // Run PDA
  const handleRunPda = (pdaStr: string) => {
    setPdaInput(pdaStr);
    computeDSCT(entities, relations, { pda: pdaStr });
  };

  // Auth logout (revokes SQLite in-memory Bearer token and signs out Firebase Auth cleanly)
  const handleLogout = async () => {
    await logoutUser();
    await signOutFirebase();
    setCurrentUser(GUEST_VIEWER_USER);
    setIsProfileOpen(false);
  };

  const activeCase = cases.find((c) => c.id === activeCaseId) || cases[0];
  // Synchronous Roy-Warshall Indirect R+ paths ensure newly added Person/Device entities and edges
  // appear immediately in GraphView, path pickers, and Header counters with zero async lag.
  const immediateIndirectPaths = useMemo(
    () => computeImmediateIndirectPaths(entities, relations),
    [entities, relations]
  );
  const indirectPaths = immediateIndirectPaths;

  return (
    <div className="flex flex-col h-screen w-screen bg-[#080C14] text-slate-100 overflow-hidden font-sans">
      {/* Universal Forensics Header with two clean tiers */}
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onOpenReport={() => setIsReportOpen(true)}
        engineStatus={engineStatus}
        indirectCount={indirectPaths.length}
        currentUser={currentUser}
        activeCaseTitle={activeCase.title}
        onOpenCaseDashboard={openCaseDashboard}
        onOpenNewCase={openNewCaseModal}
        onOpenDemo={() => setIsDemoOpen(true)}
        onOpenTests={() => setIsTestsOpen(true)}
        onOpenLimitations={() => setIsLimitationsOpen(true)}
        onOpenAudit={() => setIsAuditOpen(true)}
        onOpenProfile={() => setIsProfileOpen(true)}
        onOpenAuth={() => setIsAuthOpen(true)}
        onQuickSwitchRole={handleQuickSwitchRole}
      />

      {verificationToast && (
        <div
          className={`fixed bottom-20 left-4 z-50 max-w-md px-4 py-3 rounded-xl shadow-2xl flex items-start gap-2.5 text-xs border ${
            verificationToast.type === 'success'
              ? 'bg-[#0C1D17] border-emerald-700/70 text-emerald-200'
              : 'bg-[#1A1016] border-rose-700/70 text-rose-200'
          }`}
        >
          {verificationToast.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          )}
          <span className="flex-1 leading-relaxed">{verificationToast.message}</span>
          <button
            onClick={() => setVerificationToast(null)}
            className="text-slate-300/70 hover:text-white shrink-0"
            aria-label="Dismiss verification notice"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {rbacNotice && (
        <div className="fixed bottom-20 right-4 z-50 max-w-md bg-[#1A1016] border border-rose-700/70 text-rose-200 px-4 py-3 rounded-xl shadow-2xl flex items-start gap-2.5 text-xs">
          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          <span className="flex-1 leading-relaxed">{rbacNotice}</span>
          <button
            onClick={() => setRbacNotice(null)}
            className="text-rose-300/70 hover:text-white shrink-0"
            aria-label="Dismiss notice"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Main View Area */}
      <main className="flex-1 overflow-hidden relative bg-[#080C14]">
        {activeTab === 'graph' && (
          <GraphView
            entities={entities}
            relations={relations}
            indirectPaths={indirectPaths}
            selectedEntityId={selectedEntityId}
            onSelectEntity={setSelectedEntityId}
            onActivePathChange={setActiveGraphPath}
            dsctHighlight={dsctHighlight}
            onClearDsctHighlight={() => setDsctHighlight(null)}
            onAddEntity={handleAddEntity}
            onAddRelation={handleAddRelation}
            initialFocusPath={graphFocusPath}
            onExplainPath={(selectedPath) => {
              setAiExplainSeed({
                id: Date.now(),
                targetSubTab: 'investigate',
                selectedPath,
              });
              setActiveTab('ai_assistant');
            }}
          />
        )}

        {activeTab === 'database' && (
          <EvidenceDatabase
            entities={entities}
            relations={relations}
            cases={cases}
            activeCaseId={activeCaseId}
            onSelectCase={handleSelectCase}
            onAddEntity={handleAddEntity}
            onUpdateEntity={handleUpdateEntity}
            onDeleteEntity={handleDeleteEntity}
            onAddRelation={handleAddRelation}
            onUpdateRelation={handleUpdateRelation}
            onDeleteRelation={handleDeleteRelation}
            onImportCaseJson={handleImportCaseJson}
            onImportCsvRelations={handleImportCsvRelations}
            onOpenNewCase={openNewCaseModal}
            onExportCaseSnapshot={handleExportCaseSnapshot}
            onViewPathOnGraph={handleViewPathOnGraph}
          />
        )}

        {activeTab === 'sql_db' && (
          <DatabaseSchemaView
            activeCaseId={activeCaseId}
            dataVersion={dbDataVersion}
            onDbContextChange={setSqlContext}
          />
        )}

        {activeTab === 'ai_assistant' && (
          <AiAssistantPanel
            activeCase={activeCase}
            entities={entities}
            relations={relations}
            dsctData={dsctData}
            currentUser={currentUser}
            logsText={logsText}
            dfaSequence={dfaSequence}
            cfgLine={cfgLine}
            pdaInput={pdaInput}
            explainSeed={aiExplainSeed}
            onJumpToEntity={(entityId) => {
              setSelectedEntityId(entityId);
              setActiveTab('graph');
            }}
            onCommitEntity={(entity) => {
              void handleAddEntity(entity);
            }}
            onSyncDsctInputs={(opts) => {
              if (opts.logs !== undefined) setLogsText(opts.logs);
              if (opts.dfaSeq !== undefined) setDfaSequence(opts.dfaSeq);
              if (opts.cfg !== undefined) setCfgLine(opts.cfg);
              if (opts.pda !== undefined) setPdaInput(opts.pda);
              computeDSCT(entities, relations, opts);
            }}
            onOpenAudit={() => setIsAuditOpen(true)}
            onRbacBlocked={(msg) => setRbacNotice(msg)}
          />
        )}

        {activeTab === 'sets' && dsctData?.set_theory && (
          <SetTheoryView
            setTheoryData={dsctData.set_theory}
            entities={entities}
            onHighlightOnGraph={handleHighlightOnGraph}
          />
        )}

        {activeTab === 'relations' && dsctData?.relations_and_closure && (
          <RelationsFunctionsView
            relationsData={dsctData.relations_and_closure}
            compositionData={dsctData.relation_composition}
            functionData={dsctData.function_analysis}
            benchmarks={dsctData.benchmarks}
            entities={entities}
            onMathContextChange={setRelationsContext}
            onHighlightOnGraph={handleHighlightOnGraph}
            onExplainWarshallStep={(stepIdx) => {
              setAiExplainSeed({
                id: Date.now(),
                targetSubTab: 'explain',
                topic: 'warshall_step',
                warshallStepIdx: stepIdx,
              });
              setActiveTab('ai_assistant');
            }}
            onExplainProperties={(mode) => {
              setAiExplainSeed({
                id: Date.now(),
                targetSubTab: 'explain',
                topic: 'relation_properties',
                relationMode: mode,
              });
              setActiveTab('ai_assistant');
            }}
          />
        )}

        {activeTab === 'automata' && dsctData?.dfa_analysis && (
          <AutomataView
            dfaData={dsctData.dfa_analysis}
            nfaToDfaData={dsctData.nfa_to_dfa}
            entities={entities}
            onRunSequence={handleRunDfaSequence}
            onHighlightOnGraph={handleHighlightOnGraph}
          />
        )}

        {activeTab === 'regex' && dsctData?.regex_analysis && (
          <RegexForensicsView
            regexResults={dsctData.regex_analysis}
            currentLogs={logsText}
            entities={entities}
            onUpdateLogs={handleUpdateLogs}
            onAddEntity={handleAddEntity}
            onHighlightOnGraph={handleHighlightOnGraph}
          />
        )}

        {activeTab === 'cfg' && dsctData?.cfg_analysis && (
          <CfgParseTreeView
            cfgData={dsctData.cfg_analysis}
            entities={entities}
            onParseLine={handleParseCfgLine}
            onHighlightOnGraph={handleHighlightOnGraph}
          />
        )}

        {activeTab === 'pda' && dsctData?.pda_analysis && (
          <PdaView
            pdaData={dsctData.pda_analysis}
            entities={entities}
            onRunPda={handleRunPda}
            onHighlightOnGraph={handleHighlightOnGraph}
          />
        )}

        {['sets', 'relations', 'automata', 'regex', 'cfg', 'pda'].includes(activeTab) && !dsctData && (
          <div className="flex flex-col items-center justify-center h-full p-6 text-center text-slate-400">
            <div className="w-8 h-8 border-2 border-indigo-500/30 border-t-indigo-400 rounded-full animate-spin mb-3" />
            <div className="text-sm font-medium text-slate-200">Computing DSCT Mathematical Models...</div>
            <p className="text-xs text-slate-500 mt-1 max-w-sm">
              Evaluating sets, Roy-Warshall transitive closure, automata traces, regex IOCs, CFG parse tree, and PDA stack for {activeCase.title}.
            </p>
          </div>
        )}
      </main>

      {/* Case Report Modal (Findings Report + Upload & Scan Case Report) */}
      {isReportOpen && (
        <CaseReportModal
          currentCase={activeCase}
          entities={entities}
          relations={relations}
          dsctData={dsctData}
          currentUser={currentUser}
          onCreateCase={handleCreateCase}
          onQuickSwitchToInvestigator={() => handleQuickSwitchRole('investigator')}
          onOpenAuth={() => setIsAuthOpen(true)}
          onClose={() => setIsReportOpen(false)}
        />
      )}

      {/* Authentication Modal (Login / Register / Verify Email) */}
      <AuthModal
        isOpen={isAuthOpen}
        onClose={() => setIsAuthOpen(false)}
        onSuccess={(user) => {
          setCurrentUser(user);
        }}
      />

      {/* User Profile Modal */}
      <UserProfileModal
        isOpen={isProfileOpen}
        user={currentUser}
        caseCount={cases.length}
        onClose={() => setIsProfileOpen(false)}
        onLogout={handleLogout}
        onOpenAuth={() => setIsAuthOpen(true)}
      />

      {/* Case Dashboard & Add New Case Modal */}
      <CaseDashboardModal
        isOpen={isCaseDashboardOpen}
        initialShowCreate={caseDashboardCreateMode}
        cases={cases}
        activeCaseId={activeCaseId}
        currentUser={currentUser}
        onSelectCase={handleSelectCase}
        onCreateCase={handleCreateCase}
        onCloneCase={handleCloneCase}
        onDeleteCase={handleDeleteCase}
        onSeedDemoData={handleSeedDemoData}
        onExportCaseSnapshot={handleExportCaseSnapshot}
        onQuickSwitchToInvestigator={() => handleQuickSwitchRole('investigator')}
        onOpenAuth={() => setIsAuthOpen(true)}
        onClose={() => {
          setIsCaseDashboardOpen(false);
          setCaseDashboardCreateMode(false);
        }}
      />

      {/* 22 Automated Python Unit Test Suite Modal */}
      <TestSuiteModal
        isOpen={isTestsOpen}
        onClose={() => setIsTestsOpen(false)}
      />

      {/* 5-Minute Exam Presentation Demo Script Modal */}
      <GuidedDemoModal
        isOpen={isDemoOpen}
        onClose={() => setIsDemoOpen(false)}
        onNavigateTab={(tab) => {
          setActiveTab(tab);
          setIsDemoOpen(false);
        }}
        onTriggerDfaDemo={() => {
          handleRunDfaSequence('s a l e x');
        }}
      />

      {/* System Limitations & Future Work Defense Modal */}
      <LimitationsModal
        isOpen={isLimitationsOpen}
        onClose={() => setIsLimitationsOpen(false)}
      />

      {/* Chain of Custody Audit Log Drawer */}
      <AuditLogDrawer
        isOpen={isAuditOpen}
        activeCaseId={activeCaseId}
        currentUser={currentUser}
        onSeedDemoData={handleSeedDemoData}
        onClose={() => setIsAuditOpen(false)}
      />

      {/* Non-Intrusive Interactive Character Buddy Investigation Companion */}
      <CharacterBuddy
        activeCase={activeCase}
        entities={entities}
        relations={relations}
        dsctData={dsctData}
        currentUser={currentUser}
        activeTab={activeTab}
        selectedEntityId={selectedEntityId}
        activePath={activeGraphPath}
        relationsContext={relationsContext}
        sqlContext={sqlContext}
        activeModal={
          isReportOpen
            ? 'report'
            : isAuditOpen
            ? 'audit'
            : isTestsOpen
            ? 'tests'
            : isCaseDashboardOpen
            ? 'cases'
            : isDemoOpen
            ? 'demo'
            : isLimitationsOpen
            ? 'limitations'
            : null
        }
        dfaSequence={dfaSequence}
        cfgLine={cfgLine}
        pdaInput={pdaInput}
        rbacNotice={rbacNotice}
        onJumpToEntity={(entityId) => {
          setSelectedEntityId(entityId);
          setActiveTab('graph');
        }}
        onOpenFullAiLab={() => setActiveTab('ai_assistant')}
        onOpenAudit={() => setIsAuditOpen(true)}
      />
    </div>
  );
}
