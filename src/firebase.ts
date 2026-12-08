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

if (hasValidConfig && loadedConfig) {
  appInstance = initializeApp(loadedConfig);
  dbInstance = loadedConfig.firestoreDatabaseId
    ? getFirestore(appInstance, loadedConfig.firestoreDatabaseId)
    : getFirestore(appInstance);
  authInstance = getAuth(appInstance);

  // Startup connection validation per Firebase integration guidelines
  const testConnection = async () => {
    if (!dbInstance) return;
    try {
      await getDocFromServer(doc(dbInstance, 'test', 'connection'));
    } catch (error) {
      if (error instanceof Error && error.message.includes('the client is offline')) {
        console.error('Please check your Firebase configuration.');
      }
    }
  };
  void testConnection();
}

export const firebaseConfigured = hasValidConfig;
export const firebaseApp = appInstance;
export const db = dbInstance;
export const auth = authInstance;
