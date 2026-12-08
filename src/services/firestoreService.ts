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

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const current = auth?.currentUser;
  const errInfo: FirestoreErrorInfo = {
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
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export function isFirebaseReady(): boolean {
  return Boolean(firebaseConfigured && auth && db);
}

/**
 * Ensures the signed-in Google user has a Firestore profile under /users/{uid}
 * and isolated private contact details under /users/{uid}/private/info.
 * Least privilege: non-bootstrapped accounts always start with role='viewer'.
 */
export async function ensureUserProfile(fbUser: FirebaseUser): Promise<User> {
  const safeDisplayName = (fbUser.displayName || fbUser.email?.split('@')[0] || 'Forensic Analyst')
    .trim()
    .slice(0, 100);
  const safeEmail = (fbUser.email || '').trim().toLowerCase().slice(0, 254);

  const isBootstrappedAdmin =
    Boolean(fbUser.emailVerified) && safeEmail === BOOTSTRAPPED_ADMIN_EMAIL;
  const defaultRole: UserRole = isBootstrappedAdmin ? 'admin' : 'viewer';

  if (!db) {
    return {
      id: fbUser.uid,
      name: safeDisplayName,
      email: safeEmail || 'google-user@forensics.local',
      role: defaultRole,
      created_at: new Date().toISOString(),
    };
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
    handleFirestoreError(error, OperationType.WRITE, profilePath);
  }

  // Keep private path referenced for diagnostics without exposing PII publicly
  void privatePath;

  return {
    id: fbUser.uid,
    name: resolvedName,
    email: safeEmail || 'google-user@forensics.local',
    role: resolvedRole,
    created_at: fbUser.metadata?.creationTime || new Date().toISOString(),
  };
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
  return onAuthStateChanged(auth, onUserChange);
}
