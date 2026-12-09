/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useCallback } from 'react';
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
import { requestDSCTAnalysis } from './services/dsctClient';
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
} from './services/firestoreService';
import { Header, ActiveTab, DemoRoleTarget } from './components/Header';
import { GraphView } from './components/GraphView';
import { EvidenceDatabase } from './components/EvidenceDatabase';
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

  // Save state to LocalStorage
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY_CASE, activeCaseId);
      localStorage.setItem(STORAGE_KEY_ENTITIES, JSON.stringify(entities));
      localStorage.setItem(STORAGE_KEY_RELATIONS, JSON.stringify(relations));
      localStorage.setItem(STORAGE_KEY_CASES_LIST, JSON.stringify(cases));
    } catch {}
  }, [activeCaseId, entities, relations, cases]);

  // Sync to SQLite in background (only when authenticated with Investigator/Admin Bearer token)
  const syncToSqlite = useCallback(
    async (caseId: string, currentEntities: EvidenceEntity[], currentRelations: EvidenceRelation[]) => {
      const token = getStoredToken();
      if (!token || currentUser.role === 'viewer') return;
      const targetCase = cases.find((c) => c.id === caseId);

      try {
        const res = await fetch('/api/db/sync', {
          method: 'POST',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({
            case_id: caseId,
            case_name: targetCase?.title || 'Forensic Case',
            description: targetCase?.description || '',
            incident_type: targetCase?.incidentType || 'Digital Forensic Investigation',
            sample_logs: targetCase?.sampleLogs ?? logsText,
            entities: currentEntities,
            relations: currentRelations,
          }),
        });
        if (res.status === 401) {
          handleSessionExpired();
        } else if (res.status === 403) {
          const data = await res.json().catch(() => ({}));
          void verifyCurrentSession();
          setRbacNotice(
            data?.message || 'Forbidden (HTTP 403): Viewer role cannot sync or modify case records in SQLite.'
          );
        }
      } catch (err) {
        console.warn('Background SQLite sync note:', err);
      }
    },
    [cases, currentUser, logsText]
  );

  // Run full DSCT calculation (invoking Python backend through server.ts)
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
      try {
        const response = await requestDSCTAnalysis(currentEntities, currentRelations, {
          dfaSequence: opts?.dfaSeq || dfaSequence,
          logsText: opts?.logs !== undefined ? opts.logs : logsText,
          cfgLine: opts?.cfg || cfgLine,
          pdaInput: opts?.pda || pdaInput,
        });
        setDsctData(response);
        setEngineStatus(response.engine || 'Python DSCT v3.0 Active');
      } catch (err: any) {
        console.error('Error executing DSCT mathematical analysis:', err);
        setEngineStatus('DSCT Hybrid Active');
      }
    },
    [dfaSequence, logsText, cfgLine, pdaInput]
  );

  // Initial and reactive calculation
  useEffect(() => {
    computeDSCT(entities, relations);
    syncToSqlite(activeCaseId, entities, relations);
  }, [entities, relations, activeCaseId, computeDSCT, syncToSqlite]);

  // Handle Case Switching
  const handleSelectCase = (caseId: string) => {
    const selected = cases.find((c) => c.id === caseId);
    if (!selected) return;

    setActiveCaseId(caseId);
    setEntities(selected.entities);
    setRelations(selected.relations);
    setLogsText(selected.sampleLogs || '');
    setSelectedEntityId(null);
    setActiveGraphPath(null);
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

    setCases((prev) => [createdCase, ...prev]);
    setActiveCaseId(createdCase.id);
    setEntities(createdCase.entities);
    setRelations(createdCase.relations);
    setLogsText(createdCase.sampleLogs);
    setSelectedEntityId(null);
    setActiveGraphPath(null);
    setDsctHighlight(null);
    setActiveTab('graph');
    setIsCaseDashboardOpen(false);
    setIsReportOpen(false);
    setCaseDashboardCreateMode(false);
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

    setCases((prev) => [cloned, ...prev]);
    setActiveCaseId(cloned.id);
    setEntities(cloned.entities);
    setRelations(cloned.relations);
    setLogsText(cloned.sampleLogs);
    setSelectedEntityId(null);
    setActiveGraphPath(null);
    setDsctHighlight(null);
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

    const remaining = cases.filter((c) => c.id !== targetCase.id);
    setCases(remaining);

    if (activeCaseId === targetCase.id && remaining.length > 0) {
      const fallback = remaining[0];
      setActiveCaseId(fallback.id);
      setEntities(fallback.entities);
      setRelations(fallback.relations);
      setLogsText(fallback.sampleLogs || '');
      setSelectedEntityId(null);
      setActiveGraphPath(null);
      setDsctHighlight(null);
    }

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

  // Add Entity
  const handleAddEntity = (entity: EvidenceEntity) => {
    if (currentUser.role === 'viewer') {
      setRbacNotice('Forbidden (HTTP 403): Viewer role has read-only permissions and cannot modify evidence.');
      return;
    }
    setEntities((prev) => {
      const next = [...prev, entity];
      setCases((prevCases) =>
        prevCases.map((c) => (c.id === activeCaseId ? { ...c, entities: next } : c))
      );
      return next;
    });
    postAuditLog(activeCaseId, 'ADD_ENTITY', entity.type, entity.id, `Created entity ${entity.name}`);
  };

  // Delete Entity
  const handleDeleteEntity = (id: string) => {
    if (currentUser.role === 'viewer') {
      setRbacNotice('Forbidden (HTTP 403): Viewer role has read-only permissions and cannot delete evidence.');
      return;
    }
    const nextEntities = entities.filter((e) => e.id !== id);
    const nextRelations = relations.filter((r) => r.source !== id && r.target !== id);
    setEntities(nextEntities);
    setRelations(nextRelations);
    setCases((prevCases) =>
      prevCases.map((c) =>
        c.id === activeCaseId ? { ...c, entities: nextEntities, relations: nextRelations } : c
      )
    );
    if (selectedEntityId === id) setSelectedEntityId(null);
    postAuditLog(activeCaseId, 'DELETE_ENTITY', 'entity', id, `Removed evidence entity ${id}`);
  };

  // Add Relation
  const handleAddRelation = (relation: EvidenceRelation) => {
    if (currentUser.role === 'viewer') {
      setRbacNotice('Forbidden (HTTP 403): Viewer role has read-only permissions and cannot add relations.');
      return;
    }
    setRelations((prev) => {
      const next = [...prev, relation];
      setCases((prevCases) =>
        prevCases.map((c) => (c.id === activeCaseId ? { ...c, relations: next } : c))
      );
      return next;
    });
    postAuditLog(
      activeCaseId,
      'ADD_RELATION',
      'relation',
      relation.id,
      `Linked ${relation.source} --[${relation.label}]--> ${relation.target}`
    );
  };

  // Delete Relation
  const handleDeleteRelation = (id: string) => {
    if (currentUser.role === 'viewer') {
      setRbacNotice('Forbidden (HTTP 403): Viewer role has read-only permissions and cannot delete relations.');
      return;
    }
    setRelations((prev) => {
      const next = prev.filter((r) => r.id !== id);
      setCases((prevCases) =>
        prevCases.map((c) => (c.id === activeCaseId ? { ...c, relations: next } : c))
      );
      return next;
    });
    postAuditLog(activeCaseId, 'DELETE_RELATION', 'relation', id, `Deleted edge ${id}`);
  };

  // Import Case from JSON
  const handleImportCaseJson = (importedCase: {
    entities: EvidenceEntity[];
    relations: EvidenceRelation[];
    title?: string;
  }) => {
    if (currentUser.role === 'viewer') {
      setRbacNotice('Forbidden (HTTP 403): Viewer role has read-only permissions and cannot import case files.');
      return;
    }
    if (importedCase.entities && importedCase.relations) {
      setEntities(importedCase.entities);
      setRelations(importedCase.relations);
      if (importedCase.title) {
        const newId = `case_imported_${Date.now()}`;
        const newEntry: CaseStudy = {
          id: newId,
          title: importedCase.title,
          description: 'Imported investigative evidence file',
          incidentType: 'Imported Forensic File',
          sampleLogs: '',
          entities: importedCase.entities,
          relations: importedCase.relations,
        };
        setCases((prev) => [newEntry, ...prev]);
        setActiveCaseId(newId);
      } else {
        setCases((prevCases) =>
          prevCases.map((c) =>
            c.id === activeCaseId
              ? { ...c, entities: importedCase.entities, relations: importedCase.relations }
              : c
          )
        );
      }
      postAuditLog(
        activeCaseId,
        'IMPORT_JSON',
        'case_file',
        activeCaseId,
        `Imported ${importedCase.entities.length} entities and ${importedCase.relations.length} relations from external JSON file`
      );
    }
  };

  // Update Logs
  const handleUpdateLogs = (newLogs: string) => {
    setLogsText(newLogs);
    setCases((prevCases) =>
      prevCases.map((c) => (c.id === activeCaseId ? { ...c, sampleLogs: newLogs } : c))
    );
    computeDSCT(entities, relations, { logs: newLogs });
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
  const indirectPaths = dsctData?.relations_and_closure?.indirect_connections || [];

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
            onDeleteEntity={handleDeleteEntity}
            onAddRelation={handleAddRelation}
            onDeleteRelation={handleDeleteRelation}
            onImportCaseJson={handleImportCaseJson}
            onOpenNewCase={openNewCaseModal}
            onExportCaseSnapshot={handleExportCaseSnapshot}
          />
        )}

        {activeTab === 'sql_db' && (
          <DatabaseSchemaView
            activeCaseId={activeCaseId}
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
              setEntities((prev) => {
                if (prev.some((e) => e.id === entity.id)) return prev;
                const next = [...prev, entity];
                setCases((prevCases) =>
                  prevCases.map((c) => (c.id === activeCaseId ? { ...c, entities: next } : c))
                );
                return next;
              });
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
