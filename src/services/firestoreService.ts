import {
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  User as FirebaseUser,
} from 'firebase/auth';
import {
  doc,
  getDoc,
  setDoc,
  serverTimestamp,
} from 'firebase/firestore';
import { auth, db, firebaseConfigured } from '../firebase';
import { User, UserRole } from '../types';

export const BOOTSTRAPPED_ADMIN_EMAIL = 'bambleshrawani@gmail.com';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

function buildFirestoreErrorInfo(
  error: unknown,
  operationType: OperationType,
  path: string | null
): FirestoreErrorInfo {
  const current = auth?.currentUser;
  return {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: current?.uid ?? null,
      email: current?.email ?? null,
      emailVerified: current?.emailVerified ?? null,
      isAnonymous: current?.isAnonymous ?? null,
      tenantId: current?.tenantId ?? null,
      providerInfo:
        current?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo = buildFirestoreErrorInfo(error, operationType, path);
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

function logFirestoreDegradedWarning(
  error: unknown,
  operationType: OperationType,
  path: string | null
): FirestoreErrorInfo {
  const errInfo = buildFirestoreErrorInfo(error, operationType, path);
  console.warn('Firestore sync deferred (SQLite remains authoritative):', JSON.stringify(errInfo));
  return errInfo;
}

export function isFirebaseReady(): boolean {
  return Boolean(firebaseConfigured && auth && db);
}

/**
 * Ensures the signed-in Google user has a Firestore profile under /users/{uid}
 * and isolated private contact details under /users/{uid}/private/info.
 * Least privilege: non-bootstrapped accounts always start with role='viewer'.
 * Resilient: offline, unconfigured, or permission-denied Firestore errors never break sign-in or SQLite.
 */
export async function ensureUserProfile(fbUser: FirebaseUser): Promise<User> {
  const safeDisplayName = (fbUser.displayName || fbUser.email?.split('@')[0] || 'Forensic Analyst')
    .trim()
    .slice(0, 100);
  const safeEmail = (fbUser.email || '').trim().toLowerCase().slice(0, 254);

  const isBootstrappedAdmin =
    Boolean(fbUser.emailVerified) && safeEmail === BOOTSTRAPPED_ADMIN_EMAIL;
  const defaultRole: UserRole = isBootstrappedAdmin ? 'admin' : 'viewer';

  const fallbackUser: User = {
    id: fbUser.uid,
    name: safeDisplayName,
    email: safeEmail || 'google-user@forensics.local',
    role: defaultRole,
    email_verified: Boolean(fbUser.emailVerified),
    created_at: fbUser.metadata?.creationTime || new Date().toISOString(),
  };

  if (!db || !firebaseConfigured) {
    return fallbackUser;
  }

  const profilePath = `users/${fbUser.uid}`;
  const privatePath = `users/${fbUser.uid}/private/info`;

  let resolvedRole: UserRole = defaultRole;
  let resolvedName = safeDisplayName;

  try {
    const profileRef = doc(db, 'users', fbUser.uid);
    const snap = await getDoc(profileRef);
    if (snap.exists()) {
      const data = snap.data();
      if (data.role === 'admin' || data.role === 'investigator' || data.role === 'viewer') {
        resolvedRole = data.role;
      }
      if (typeof data.displayName === 'string' && data.displayName.trim()) {
        resolvedName = data.displayName.trim().slice(0, 100);
      }
    } else if (fbUser.emailVerified) {
      await setDoc(profileRef, {
        uid: fbUser.uid,
        displayName: safeDisplayName,
        role: defaultRole,
        createdAt: serverTimestamp(),
      });
      await setDoc(doc(db, 'users', fbUser.uid, 'private', 'info'), {
        uid: fbUser.uid,
        email: safeEmail,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    // Gracefully degrade instead of throwing so offline/rules states never crash auth or local SQLite
    logFirestoreDegradedWarning(error, OperationType.WRITE, profilePath);
    return fallbackUser;
  }

  // Keep private path referenced for diagnostics without exposing PII publicly
  void privatePath;

  return {
    id: fbUser.uid,
    name: resolvedName,
    email: safeEmail || 'google-user@forensics.local',
    role: resolvedRole,
    email_verified: Boolean(fbUser.emailVerified),
    created_at: fbUser.metadata?.creationTime || new Date().toISOString(),
  };
}

/**
 * Best-effort cloud mirror of a forensic case header into Firestore /cases/{caseId}
 * strictly matching firestore.rules (verified Firebase investigator/admin owner only).
 * Never throws or blocks local SQLite persistence when unconfigured, offline, or unauthenticated.
 */
export async function syncCaseHeaderToFirestoreSafe(params: {
  id: string;
  title: string;
  description: string;
  incidentType: string;
}): Promise<{ synced: boolean; reason?: string }> {
  if (!isFirebaseReady() || !db || !auth?.currentUser) {
    return { synced: false, reason: 'firebase_not_active' };
  }
  const fbUser = auth.currentUser;
  if (!fbUser.emailVerified) {
    return { synced: false, reason: 'email_unverified' };
  }

  const safeId = params.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  const safeTitle = params.title.trim().slice(0, 200);
  const safeIncident = params.incidentType.trim().slice(0, 120);
  const safeDesc = (params.description || '').trim().slice(0, 1000);
  if (!safeId || safeTitle.length < 2 || safeIncident.length < 2) {
    return { synced: false, reason: 'invalid_case_metadata' };
  }

  const casePath = `cases/${safeId}`;
  try {
    const caseRef = doc(db, 'cases', safeId);
    const existing = await getDoc(caseRef);
    if (existing.exists()) {
      const prev = existing.data();
      if (prev.ownerId !== fbUser.uid) {
        return { synced: false, reason: 'different_owner' };
      }
      await setDoc(caseRef, {
        id: safeId,
        ownerId: prev.ownerId,
        title: safeTitle,
        description: safeDesc,
        incidentType: safeIncident,
        status: prev.status === 'review' || prev.status === 'closed' ? prev.status : 'open',
        createdAt: prev.createdAt,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(caseRef, {
        id: safeId,
        ownerId: fbUser.uid,
        title: safeTitle,
        description: safeDesc,
        incidentType: safeIncident,
        status: 'open',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
    return { synced: true };
  } catch (error) {
    logFirestoreDegradedWarning(error, OperationType.WRITE, casePath);
    return { synced: false, reason: 'firestore_unavailable_or_denied' };
  }
}

export async function signInWithGoogleFirebase(): Promise<{ user?: User; error?: string }> {
  if (!auth || !firebaseConfigured) {
    return {
      error: 'Google/Firebase Auth is not currently linked in this workspace. Use SQLite analyst credentials or link Firebase first.',
    };
  }

  try {
    const provider = new GoogleAuthProvider();
    provider.setCustomParameters({ prompt: 'select_account' });
    const credential = await signInWithPopup(auth, provider);
    const profile = await ensureUserProfile(credential.user);
    return { user: profile };
  } catch (err: any) {
    const code = err?.code || '';
    if (code === 'auth/popup-closed-by-user') {
      return { error: 'Google sign-in popup was closed before completing.' };
    }
    return { error: err?.message || 'Google sign-in failed.' };
  }
}

export async function signOutFirebase(): Promise<void> {
  if (!auth) return;
  try {
    await signOut(auth);
  } catch (err) {
    console.warn('Firebase sign-out note:', err);
  }
}

export function subscribeFirebaseAuth(
  onUserChange: (fbUser: FirebaseUser | null) => void
): () => void {
  if (!auth) {
    return () => {};
  }
  try {
    return onAuthStateChanged(auth, onUserChange, (error) => {
      console.warn('Firebase auth observer note:', error?.message || error);
    });
  } catch (err) {
    console.warn('Firebase auth subscription skipped:', err);
    return () => {};
  }
}
