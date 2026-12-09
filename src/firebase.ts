import { initializeApp, FirebaseApp } from 'firebase/app';
import { getAuth, Auth } from 'firebase/auth';
import { getFirestore, Firestore, doc, getDocFromServer } from 'firebase/firestore';

interface FirebaseAppletConfig {
  apiKey?: string;
  authDomain?: string;
  projectId?: string;
  storageBucket?: string;
  messagingSenderId?: string;
  appId?: string;
  firestoreDatabaseId?: string;
}

// Safely resolve firebase-applet-config.json when provisioned in the project root
const configModules = import.meta.glob('/firebase-applet-config.json', { eager: true }) as Record<
  string,
  { default?: FirebaseAppletConfig }
>;
const loadedConfig = Object.values(configModules)[0]?.default;

const hasValidConfig = Boolean(
  loadedConfig &&
    loadedConfig.apiKey &&
    loadedConfig.projectId &&
    loadedConfig.projectId !== 'remixed-project-id'
);

let appInstance: FirebaseApp | null = null;
let dbInstance: Firestore | null = null;
let authInstance: Auth | null = null;
let initWarning: string | null = null;
let firestoreReachable = false;

if (hasValidConfig && loadedConfig) {
  try {
    appInstance = initializeApp(loadedConfig);
    dbInstance = loadedConfig.firestoreDatabaseId
      ? getFirestore(appInstance, loadedConfig.firestoreDatabaseId)
      : getFirestore(appInstance);
    authInstance = getAuth(appInstance);

    // Non-blocking startup connection probe per Firebase integration guidelines
    const testConnection = async () => {
      if (!dbInstance) return;
      try {
        await getDocFromServer(doc(dbInstance, 'test', 'connection'));
        firestoreReachable = true;
      } catch (error: any) {
        const msg = error instanceof Error ? error.message : String(error || '');
        const code = typeof error?.code === 'string' ? error.code : '';
        if (code === 'permission-denied' || msg.includes('Missing or insufficient permissions')) {
          // Expected on locked-down default rules when unauthenticated — proves server connectivity
          firestoreReachable = true;
        } else if (msg.includes('the client is offline') || code === 'unavailable') {
          firestoreReachable = false;
          initWarning = 'Firestore appears offline; local SQLite storage remains active.';
        }
      }
    };
    void testConnection();
  } catch (error) {
    appInstance = null;
    dbInstance = null;
    authInstance = null;
    initWarning = error instanceof Error ? error.message : 'Firebase initialization failed; local SQLite remains active.';
    console.warn('Firebase initialization skipped cleanly:', initWarning);
  }
}

export const firebaseConfigured = Boolean(hasValidConfig && appInstance && dbInstance && authInstance);
export const firebaseInitWarning = initWarning;
export const isFirestoreReachable = () => firestoreReachable;
export const firebaseApp = appInstance;
export const db = dbInstance;
export const auth = authInstance;
