import { User, UserRole, AuditLogEntry } from '../types';

const LEGACY_TOKEN_KEY = 'dsct_forensics_auth_token';
const LEGACY_USER_KEY = 'dsct_forensics_auth_user';

export const GUEST_VIEWER_USER: User = {
  id: 'usr_guest',
  name: 'Guest Viewer',
  email: 'guest@forensics.local',
  role: 'viewer',
};

// Strictly in-memory session state (tokens are never persisted to localStorage or sessionStorage)
let memoryToken: string | null = null;
let memoryExpiresAt: number | null = null;
let memoryUser: User = GUEST_VIEWER_USER;
let memoryAuthProvider: 'guest' | 'sqlite' | 'firebase' = 'guest';
let expiryTimerId: number | null = null;

function buildSessionHeaders(opts?: { json?: boolean; includeToken?: boolean }): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
  };
  if (opts?.json) {
    headers['Content-Type'] = 'application/json';
  }
  if (opts?.includeToken !== false) {
    const token = getStoredToken();
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
  }
  return headers;
}

function clearExpiryTimer() {
  if (expiryTimerId !== null) {
    window.clearTimeout(expiryTimerId);
    expiryTimerId = null;
  }
}

function scheduleExpiryTimer(expiresAt: number | null) {
  clearExpiryTimer();
  if (!expiresAt || typeof window === 'undefined') return;
  const remaining = expiresAt - Date.now();
  if (remaining <= 0) {
    handleSessionExpired();
    return;
  }
  // Cap single timeout to max safe 32-bit timer value
  const delay = Math.min(remaining, 2_147_483_000);
  expiryTimerId = window.setTimeout(() => {
    if (memoryExpiresAt && Date.now() >= memoryExpiresAt) {
      handleSessionExpired();
    } else if (memoryExpiresAt) {
      scheduleExpiryTimer(memoryExpiresAt);
    }
  }, delay);
}

type SessionEvent = {
  user: User;
  isAuthenticated: boolean;
  provider: 'guest' | 'sqlite' | 'firebase';
  expiresAt: number | null;
  reason?: 'login' | 'register' | 'logout' | 'expired' | 'refresh' | 'firebase';
};

const sessionListeners = new Set<(evt: SessionEvent) => void>();

// Purge any legacy client-stored tokens/users on module load
try {
  localStorage.removeItem(LEGACY_TOKEN_KEY);
  localStorage.removeItem(LEGACY_USER_KEY);
  sessionStorage.removeItem(LEGACY_TOKEN_KEY);
  sessionStorage.removeItem(LEGACY_USER_KEY);
} catch {
  // Ignore storage restrictions
}

function notifySessionListeners(reason: SessionEvent['reason']) {
  const snapshot: SessionEvent = {
    user: memoryUser,
    isAuthenticated: isSessionAuthenticated(),
    provider: memoryAuthProvider,
    expiresAt: memoryExpiresAt,
    reason,
  };
  sessionListeners.forEach((cb) => {
    try {
      cb(snapshot);
    } catch {
      // Isolate listener errors
    }
  });
}

export function subscribeSessionChange(cb: (evt: SessionEvent) => void): () => void {
  sessionListeners.add(cb);
  return () => {
    sessionListeners.delete(cb);
  };
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export interface PasswordRuleResult {
  id: string;
  label: string;
  met: boolean;
}

export interface PasswordValidationResult {
  isValid: boolean;
  score: number;
  label: string;
  color: string;
  rules: PasswordRuleResult[];
  firstError: string | null;
}

/**
 * Password complexity validator aligned 1:1 with server/db.py validate_password_policy()
 */
export function validatePasswordStrength(password: string): PasswordValidationResult {
  const rules: PasswordRuleResult[] = [
    { id: 'length', label: '8–128 characters', met: password.length >= 8 && password.length <= 128 },
    { id: 'upper', label: 'One uppercase letter (A–Z)', met: /[A-Z]/.test(password) },
    { id: 'lower', label: 'One lowercase letter (a–z)', met: /[a-z]/.test(password) },
    { id: 'digit', label: 'One number (0–9)', met: /[0-9]/.test(password) },
    { id: 'special', label: 'One special character (!@#$...)', met: /[^A-Za-z0-9]/.test(password) },
  ];

  const metCount = rules.filter((r) => r.met).length;
  const isValid = metCount === rules.length;

  let label = 'Empty';
  let color = 'bg-slate-700';
  if (password.length > 0) {
    if (metCount <= 2) {
      label = 'Weak';
      color = 'bg-rose-500';
    } else if (metCount === 3) {
      label = 'Fair';
      color = 'bg-amber-500';
    } else if (metCount === 4) {
      label = 'Almost There';
      color = 'bg-sky-500';
    } else {
      label = 'Strong (Policy Met)';
      color = 'bg-emerald-500';
    }
  }

  const firstUnmet = rules.find((r) => !r.met);
  return {
    isValid,
    score: password.length === 0 ? 0 : Math.round((metCount / rules.length) * 100),
    label,
    color,
    rules,
    firstError: firstUnmet ? `Password requirement missing: ${firstUnmet.label}.` : null,
  };
}

export function getStoredToken(): string | null {
  if (memoryToken && memoryExpiresAt && Date.now() >= memoryExpiresAt) {
    handleSessionExpired();
    return null;
  }
  return memoryToken;
}

export function getSessionExpiresAt(): number | null {
  return memoryExpiresAt;
}

export function getAuthProvider(): 'guest' | 'sqlite' | 'firebase' {
  return memoryAuthProvider;
}

export function isSessionAuthenticated(): boolean {
  if (memoryAuthProvider === 'sqlite') {
    return Boolean(getStoredToken());
  }
  return memoryAuthProvider === 'firebase';
}

export function getStoredUser(): User {
  // Check proactive expiration when returning user
  if (memoryAuthProvider === 'sqlite' && memoryExpiresAt && Date.now() >= memoryExpiresAt) {
    handleSessionExpired();
  }
  return memoryUser;
}

export function setSession(
  user: User,
  token: string,
  expiresAt?: number,
  reason: 'login' | 'register' | 'refresh' = 'login'
) {
  memoryUser = user;
  memoryToken = token;
  memoryExpiresAt = expiresAt || Date.now() + 2 * 60 * 60 * 1000;
  memoryAuthProvider = 'sqlite';
  scheduleExpiryTimer(memoryExpiresAt);
  notifySessionListeners(reason);
}

export function setFirebaseSessionUser(user: User) {
  // Only adopt Firebase identity if no active SQLite Bearer session is overriding it
  if (memoryAuthProvider === 'sqlite' && memoryToken) return;
  clearExpiryTimer();
  memoryUser = user;
  memoryToken = null;
  memoryExpiresAt = null;
  memoryAuthProvider = 'firebase';
  notifySessionListeners('firebase');
}

export function clearSession(reason: 'logout' | 'expired' = 'logout') {
  clearExpiryTimer();
  memoryToken = null;
  memoryExpiresAt = null;
  memoryUser = GUEST_VIEWER_USER;
  memoryAuthProvider = 'guest';
  try {
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    localStorage.removeItem(LEGACY_USER_KEY);
  } catch {
    // Ignore
  }
  notifySessionListeners(reason);
}

export function handleSessionExpired() {
  if (!memoryToken && memoryAuthProvider === 'guest') return;
  clearSession('expired');
}

/**
 * Probes GET /api/auth/session on SPA load to restore a valid HttpOnly session cookie
 * without emitting 401 console errors for unauthenticated Guest Viewers.
 */
export async function restoreSessionFromServer(): Promise<{
  authenticated: boolean;
  user: User;
  expired?: boolean;
}> {
  try {
    const res = await fetch('/api/auth/session', {
      credentials: 'same-origin',
      headers: buildSessionHeaders({ includeToken: true }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data?.authenticated && data?.user && data?.token) {
      setSession(data.user, data.token, data.expiresAt, 'refresh');
      return { authenticated: true, user: data.user };
    }
    if (data?.expired && memoryAuthProvider === 'sqlite') {
      handleSessionExpired();
      return { authenticated: false, user: GUEST_VIEWER_USER, expired: true };
    }
  } catch {
    // Ignore transient startup network errors
  }
  return { authenticated: isSessionAuthenticated(), user: memoryUser };
}

export async function verifyCurrentSession(): Promise<{
  authenticated: boolean;
  user: User;
  expired?: boolean;
}> {
  const token = getStoredToken();
  if (!token) {
    return { authenticated: false, user: memoryUser };
  }

  try {
    const res = await fetch('/api/auth/me', {
      credentials: 'same-origin',
      headers: buildSessionHeaders({ includeToken: true }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      handleSessionExpired();
      return {
        authenticated: false,
        user: GUEST_VIEWER_USER,
        expired: data?.code === 'SESSION_EXPIRED',
      };
    }
    if (res.ok && data.user) {
      setSession(data.user, token, data.expiresAt || memoryExpiresAt || undefined, 'refresh');
      return { authenticated: true, user: data.user };
    }
  } catch {
    // Keep existing in-memory session on transient network failure
  }
  return { authenticated: Boolean(memoryToken), user: memoryUser };
}

export async function loginUser(
  email: string,
  password: string
): Promise<{ user?: User; error?: string; rateLimited?: boolean; retryAfterSec?: number }> {
  const cleanEmail = normalizeEmail(email);
  try {
    // Include current Bearer token (if any) so the server immediately revokes the prior session on account switch
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({ email: cleanEmail, password }),
    });

    const data = await res.json().catch(() => ({}));
    if (res.status === 429 || data.code === 'RATE_LIMITED') {
      const retryHeader = Number(res.headers.get('Retry-After'));
      const retryAfterSec =
        Number(data.retryAfterSec) || (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 60);
      return {
        error: data.message || `Too many failed sign-in attempts. Wait ${retryAfterSec} seconds.`,
        rateLimited: true,
        retryAfterSec,
      };
    }

    if (!res.ok || data.status === 'error') {
      return { error: data.message || 'Email or password is incorrect.' };
    }

    if (data.user && data.token) {
      setSession(data.user, data.token, data.expiresAt, 'login');
      return { user: data.user };
    }
    return { error: 'Invalid response from authentication server.' };
  } catch (err: any) {
    return { error: err?.message || 'Connection failure to authentication server.' };
  }
}

export interface VerificationEmailDeliveryInfo {
  sent: boolean;
  provider: string;
  deliveryStatus: 'sent' | 'failed' | 'unconfigured';
  expiresMinutes: number;
  message: string;
}

export async function registerUser(
  name: string,
  email: string,
  password: string
): Promise<{
  user?: User;
  error?: string;
  conflict?: boolean;
  verificationEmail?: VerificationEmailDeliveryInfo;
}> {
  const cleanEmail = normalizeEmail(email);
  const pwCheck = validatePasswordStrength(password);
  if (!pwCheck.isValid) {
    return { error: pwCheck.firstError || 'Password does not meet security requirements.' };
  }

  try {
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({ name: name.trim(), email: cleanEmail, password }),
    });

    const data = await res.json().catch(() => ({}));
    if (res.status === 409 || data.code === 'EMAIL_EXISTS') {
      return {
        error: data.message || 'An account with this email address already exists.',
        conflict: true,
      };
    }
    if (!res.ok || data.status === 'error') {
      return { error: data.message || 'Registration failed.' };
    }

    if (data.user && data.token) {
      setSession(data.user, data.token, data.expiresAt, 'register');
      return { user: data.user, verificationEmail: data.verificationEmail };
    }
    return { error: 'Invalid server response.' };
  } catch (err: any) {
    return { error: err?.message || 'Failed to connect to authentication server.' };
  }
}

export async function fetchEmailServiceStatus(): Promise<{ configured: boolean; provider: string }> {
  try {
    const res = await fetch('/api/email/status', { credentials: 'same-origin' });
    if (res.ok) {
      return await res.json().catch(() => ({ configured: false, provider: 'unconfigured' }));
    }
  } catch {
    // Fallback
  }
  return { configured: false, provider: 'unconfigured' };
}

export async function resendVerificationEmail(email?: string): Promise<{
  success: boolean;
  sent: boolean;
  deliveryStatus?: string;
  provider?: string;
  message: string;
  rateLimited?: boolean;
  retryAfterSec?: number;
}> {
  try {
    const res = await fetch('/api/auth/resend-verification', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify(email ? { email: normalizeEmail(email) } : {}),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        sent: false,
        message: data.message || 'Your session has expired. Please sign in again.',
      };
    }

    if (res.status === 429 || data.code === 'RATE_LIMITED') {
      const retryHeader = Number(res.headers.get('Retry-After'));
      const retryAfterSec =
        Number(data.retryAfterSec) || (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 60);
      return {
        success: false,
        sent: false,
        rateLimited: true,
        retryAfterSec,
        message: data.message || `Please wait ${retryAfterSec} seconds before resending.`,
      };
    }

    return {
      success: res.ok && data.status === 'success',
      sent: Boolean(data.sent),
      deliveryStatus: data.deliveryStatus,
      provider: data.provider,
      message: data.message || (res.ok ? 'Verification email processed.' : 'Unable to send verification email.'),
    };
  } catch (err: any) {
    return {
      success: false,
      sent: false,
      message: err?.message || 'Failed to reach verification email service.',
    };
  }
}

export async function verifyEmailToken(tokenValue: string): Promise<{
  success: boolean;
  user?: User;
  message: string;
  code?: string;
  rateLimited?: boolean;
  retryAfterSec?: number;
}> {
  const clean = tokenValue.trim();
  if (!clean) {
    return { success: false, message: 'Please enter your verification token.' };
  }
  try {
    const res = await fetch('/api/auth/verify-email', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: false }),
      body: JSON.stringify({ token: clean }),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 429 || data.code === 'RATE_LIMITED') {
      const retryHeader = Number(res.headers.get('Retry-After'));
      const retryAfterSec =
        Number(data.retryAfterSec) || (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 60);
      return {
        success: false,
        code: 'RATE_LIMITED',
        rateLimited: true,
        retryAfterSec,
        message: data.message || `Too many verification attempts. Wait ${retryAfterSec} seconds.`,
      };
    }

    if (!res.ok || data.status !== 'success') {
      return {
        success: false,
        code: data.code,
        message: data.message || 'Verification token is invalid or expired.',
      };
    }

    // Refresh in-memory user immediately if the verified account is currently signed in
    if (data.user && memoryToken && memoryUser.id === data.user.id) {
      setSession(data.user, memoryToken, memoryExpiresAt || undefined, 'refresh');
    }

    return {
      success: true,
      user: data.user,
      message: data.message || 'Email address verified.',
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Failed to verify email token.',
    };
  }
}

export interface SendCaseReportEmailPayload {
  recipientEmail: string;
  reportType: 'case_summary' | 'alert';
  caseId: string;
  caseTitle: string;
  incidentType: string;
  description: string;
  entityCount: number;
  relationCount: number;
  indirectPaths: Array<{ source: string; target: string; hops: number; path: string[] }>;
  extractedIocs: string[];
  customNote?: string;
}

export async function sendCaseReportEmail(payload: SendCaseReportEmailPayload): Promise<{
  success: boolean;
  deliveryStatus?: string;
  provider?: string;
  messageId?: string;
  message: string;
  forbidden?: boolean;
  rateLimited?: boolean;
  retryAfterSec?: number;
}> {
  const token = getStoredToken();
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  try {
    const res = await fetch('/api/reports/send-email', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({
        ...payload,
        recipientEmail: normalizeEmail(payload.recipientEmail),
      }),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        message: data.message || 'Your session expired. Sign in as an Investigator or Administrator to email reports.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message: data.message || 'Forbidden (HTTP 403): Only Investigators and Administrators can email case reports.',
      };
    }
    if (res.status === 429) {
      const retryHeader = Number(res.headers.get('Retry-After'));
      const retryAfterSec =
        Number(data.retryAfterSec) || (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 60);
      return {
        success: false,
        rateLimited: true,
        retryAfterSec,
        message: data.message || `Email rate limit reached. Try again in ${retryAfterSec} seconds.`,
      };
    }

    return {
      success: res.ok && data.status === 'success',
      deliveryStatus: data.deliveryStatus,
      provider: data.provider,
      messageId: data.messageId,
      message: data.message || (res.ok ? 'Case report sent.' : 'Failed to send case report email.'),
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Unable to connect to email delivery server.',
    };
  }
}

export async function logoutUser(): Promise<void> {
  const token = memoryToken;
  clearSession('logout');
  try {
    const headers: Record<string, string> = { 'X-Requested-With': 'XMLHttpRequest' };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
    });
  } catch {
    // Token already cleared from client memory
  }
}

export async function changeUserPassword(
  oldPassword: string,
  newPassword: string
): Promise<{ success: boolean; message?: string }> {
  const token = getStoredToken();
  if (!token) {
    return { success: false, message: 'Sign in with a SQLite analyst account to update your password.' };
  }

  const pwCheck = validatePasswordStrength(newPassword);
  if (!pwCheck.isValid) {
    return { success: false, message: pwCheck.firstError || 'New password does not meet policy requirements.' };
  }

  try {
    const res = await fetch('/api/auth/change-password', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({ oldPassword, newPassword }),
    });

    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      handleSessionExpired();
      return { success: false, message: data.message || 'Your session has expired. Please sign in again.' };
    }
    if (!res.ok || data.status === 'error') {
      return { success: false, message: data.message || 'Failed to update password.' };
    }
    // Adopt newly rotated session token so prior sessions are invalidated seamlessly
    if (data.token) {
      setSession(memoryUser, data.token, data.expiresAt, 'refresh');
    }
    return { success: true, message: data.message || 'Password successfully updated.' };
  } catch (err: any) {
    return { success: false, message: err?.message || 'Connection error.' };
  }
}

export async function fetchAdminUsers(): Promise<{ users?: User[]; error?: string }> {
  const token = getStoredToken();
  if (!token) {
    return { error: 'Administrator session required.' };
  }
  try {
    const res = await fetch('/api/admin/users', {
      credentials: 'same-origin',
      headers: buildSessionHeaders({ includeToken: true }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      handleSessionExpired();
      return { error: data.message || 'Session expired.' };
    }
    if (res.status === 403) {
      void verifyCurrentSession();
      return { error: data.message || 'Forbidden (HTTP 403): Administrator role required.' };
    }
    if (!res.ok) {
      return { error: data.message || `Request failed (HTTP ${res.status}).` };
    }
    return { users: data.users || [] };
  } catch (err: any) {
    return { error: err?.message || 'Failed to load user directory.' };
  }
}

export async function updateUserRoleAdmin(
  userId: string,
  role: UserRole
): Promise<{ user?: User; error?: string }> {
  const token = getStoredToken();
  if (!token) {
    return { error: 'Administrator session required.' };
  }
  try {
    const res = await fetch(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({ role }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      handleSessionExpired();
      return { error: data.message || 'Session expired.' };
    }
    if (res.status === 403) {
      void verifyCurrentSession();
      return { error: data.message || 'Forbidden (HTTP 403): Administrator role required.' };
    }
    if (!res.ok || data.status === 'error') {
      return { error: data.message || 'Failed to update role.' };
    }
    // If Admin changed their own role, refresh in-memory user immediately
    if (data.user && data.user.id === memoryUser.id && memoryToken) {
      setSession(data.user, memoryToken, memoryExpiresAt || undefined, 'refresh');
    }
    return { user: data.user };
  } catch (err: any) {
    return { error: err?.message || 'Failed to update role.' };
  }
}

export async function fetchAuditLogs(caseId?: string): Promise<AuditLogEntry[]> {
  try {
    const url = caseId ? `/api/audit-logs?case_id=${encodeURIComponent(caseId)}` : '/api/audit-logs';
    const res = await fetch(url);
    if (res.ok) {
      return await res.json();
    }
  } catch (err) {
    console.warn('Failed to fetch audit logs from SQLite server:', err);
  }

  return [];
}

export async function recordAuditAction(
  action: string,
  targetType: string,
  targetId: string,
  details: string,
  caseId?: string
) {
  const token = getStoredToken();
  // Skip unauthenticated background audit POSTs so read-only Guest Viewers never trigger noisy 401s
  if (!token) return;

  try {
    const res = await fetch('/api/audit-logs', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({
        case_id: caseId || null,
        action,
        target_type: targetType,
        target_id: targetId,
        details,
      }),
    });
    if (res.status === 401) {
      handleSessionExpired();
    }
  } catch (err) {
    console.warn('Audit record failed:', err);
  }
}

export function postAuditLog(
  caseId: string,
  action: string,
  targetType: string,
  targetId: string,
  details: string
) {
  return recordAuditAction(action, targetType, targetId, details, caseId);
}

export interface CreateCaseServerPayload {
  title: string;
  incidentType: string;
  description: string;
  sampleLogs?: string;
  entities?: Array<{
    id: string;
    name: string;
    type: string;
    description?: string;
    timestamp?: string;
    metadata?: Record<string, string>;
  }>;
  relations?: Array<{
    id?: string;
    source: string;
    target: string;
    label: string;
    confidence?: number;
    timestamp?: string;
  }>;
}

export async function createCaseOnServer(payload: CreateCaseServerPayload): Promise<{
  success: boolean;
  caseData?: {
    id: string;
    title: string;
    incidentType: string;
    description: string;
    sampleLogs: string;
    entities: any[];
    relations: any[];
  };
  forbidden?: boolean;
  expired?: boolean;
  message?: string;
}> {
  try {
    const res = await fetch('/api/db/cases', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        expired: true,
        message: data?.message || 'Your session has expired. Sign in as an Investigator or Administrator to create cases.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message:
          data?.message ||
          'Forbidden (HTTP 403): Only Investigators and Administrators can create new forensic cases.',
      };
    }
    if (!res.ok || data?.status !== 'success' || !data?.case) {
      return {
        success: false,
        message: data?.message || 'Unable to create new case file.',
      };
    }

    return {
      success: true,
      caseData: data.case,
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Connection error while creating new case.',
    };
  }
}

export async function cloneCaseOnServer(
  caseId: string,
  sourceCase?: {
    title: string;
    incidentType: string;
    description: string;
    sampleLogs?: string;
    entities: any[];
    relations: any[];
  },
  newTitle?: string
): Promise<{
  success: boolean;
  caseData?: {
    id: string;
    title: string;
    incidentType: string;
    description: string;
    sampleLogs: string;
    entities: any[];
    relations: any[];
  };
  forbidden?: boolean;
  expired?: boolean;
  message?: string;
}> {
  try {
    const res = await fetch(`/api/db/cases/${encodeURIComponent(caseId)}/clone`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({
        title: newTitle,
        sourceCase,
      }),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        expired: true,
        message: data?.message || 'Your session has expired. Sign in as an Investigator or Administrator to clone cases.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message:
          data?.message ||
          'Forbidden (HTTP 403): Only Investigators and Administrators can clone forensic cases.',
      };
    }
    if (!res.ok || data?.status !== 'success' || !data?.case) {
      return {
        success: false,
        message: data?.message || 'Unable to clone forensic case.',
      };
    }

    return { success: true, caseData: data.case };
  } catch (err: any) {
    return { success: false, message: err?.message || 'Connection error while cloning case.' };
  }
}

export async function deleteCaseOnServer(
  caseId: string,
  title?: string
): Promise<{
  success: boolean;
  deletedId?: string;
  forbidden?: boolean;
  expired?: boolean;
  message?: string;
}> {
  try {
    const res = await fetch(`/api/db/cases/${encodeURIComponent(caseId)}`, {
      method: 'DELETE',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({ title }),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        expired: true,
        message: data?.message || 'Your session has expired. Sign in as an Investigator or Administrator to delete cases.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message:
          data?.message ||
          'Forbidden (HTTP 403): Only Investigators and Administrators can delete forensic cases.',
      };
    }
    if (!res.ok || data?.status !== 'success') {
      return {
        success: false,
        message: data?.message || 'Unable to delete forensic case.',
      };
    }

    return { success: true, deletedId: data.deletedId || caseId };
  } catch (err: any) {
    return { success: false, message: err?.message || 'Connection error while deleting case.' };
  }
}

const DEMO_ACCOUNTS: Record<'admin' | 'investigator' | 'viewer', { email: string; password: string }> = {
  admin: { email: 'admin@forensics.local', password: 'Admin@1234' },
  investigator: { email: 'investigator@forensics.local', password: 'Investigate@1234' },
  viewer: { email: 'viewer@forensics.local', password: 'Viewer@1234' },
};

/**
 * Authenticates via real POST /api/auth/login (or revokes session for Guest Viewer) so
 * server-side RBAC enforcement (HTTP 403 / 429 & SQLite audit trail) remains 100% genuine.
 */
export async function switchDemoRoleAccount(
  target: 'guest' | 'viewer' | 'investigator' | 'admin'
): Promise<{ user?: User; error?: string; rateLimited?: boolean; retryAfterSec?: number }> {
  if (target === 'guest') {
    await logoutUser();
    return { user: GUEST_VIEWER_USER };
  }
  const creds = DEMO_ACCOUNTS[target];
  return loginUser(creds.email, creds.password);
}

/**
 * Records a forensic JSON or CSV case snapshot export authoritatively in SQLite audit_logs.
 */
export async function recordCaseExportAudit(params: {
  caseId: string;
  caseTitle: string;
  format: 'json' | 'csv';
  filename: string;
  entityCount: number;
  relationCount: number;
  indirectPathCount: number;
  includesDsctContext: boolean;
}): Promise<{ ok: boolean; expired?: boolean; message?: string }> {
  try {
    const res = await fetch(`/api/db/cases/${encodeURIComponent(params.caseId)}/export-audit`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({
        format: params.format,
        filename: params.filename,
        caseTitle: params.caseTitle,
        entityCount: params.entityCount,
        relationCount: params.relationCount,
        indirectPathCount: params.indirectPathCount,
        includesDsctContext: params.includesDsctContext,
      }),
    });
    if (res.status === 401) {
      handleSessionExpired();
      return { ok: false, expired: true, message: 'Session expired while logging export.' };
    }
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

/**
 * Triggers the server-enforced demo data restore/seed endpoint (POST /api/db/seed-demo).
 * Requires Investigator or Administrator role on the server (returns HTTP 403 for Viewer/Guest
 * and records either DEMO_DATA_SEEDED or ACCESS_DENIED_403 in SQLite audit_logs).
 */
export async function seedDemoDataOnServer(): Promise<{
  success: boolean;
  restoredCaseIds?: string[];
  restoredCases?: Array<{
    id: string;
    title: string;
    incidentType: string;
    description: string;
    sampleLogs: string;
    entities: any[];
    relations: any[];
  }>;
  totalCases?: number;
  preservedCustomCases?: number;
  forbidden?: boolean;
  expired?: boolean;
  message: string;
}> {
  try {
    const res = await fetch('/api/db/seed-demo', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify({}),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        expired: true,
        message:
          data?.message ||
          'Your session has expired. Sign in as an Investigator or Administrator to restore demo data.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message:
          data?.message ||
          'Forbidden (HTTP 403): Only Investigators and Administrators can restore or seed demo forensic cases.',
      };
    }
    if (!res.ok || data?.status !== 'success') {
      return {
        success: false,
        message: data?.message || 'Unable to restore demo forensic cases.',
      };
    }

    return {
      success: true,
      restoredCaseIds: Array.isArray(data.restoredCaseIds) ? data.restoredCaseIds : [],
      restoredCases: Array.isArray(data.restoredCases) ? data.restoredCases : [],
      totalCases: typeof data.totalCases === 'number' ? data.totalCases : undefined,
      preservedCustomCases:
        typeof data.preservedCustomCases === 'number' ? data.preservedCustomCases : 0,
      message: data.message || 'Restored canonical demo forensic cases cleanly.',
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Connection error while restoring demo data.',
    };
  }
}

export interface HydratedServerCase {
  id: string;
  title: string;
  incidentType: string;
  description: string;
  sampleLogs: string;
  entities: any[];
  relations: any[];
}

/**
 * Fetches all persisted forensic cases (with entities, relations, and logs) from SQLite.
 */
export async function fetchCasesFromServer(): Promise<{
  success: boolean;
  cases?: HydratedServerCase[];
  message?: string;
}> {
  try {
    const res = await fetch('/api/db/cases?include=full', {
      credentials: 'same-origin',
      headers: buildSessionHeaders({ includeToken: false }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !Array.isArray(data)) {
      return {
        success: false,
        message: data?.message || data?.error || `Failed to load cases from SQLite (HTTP ${res.status}).`,
      };
    }
    return {
      success: true,
      cases: data as HydratedServerCase[],
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Unable to reach SQLite database service.',
    };
  }
}

/**
 * Persists entity/relation/log edits for an existing case atomically to SQLite via POST /api/db/sync.
 * Enforces server-side RBAC (HTTP 403 for Viewer/Guest, logged as ACCESS_DENIED_403) and returns
 * normalized persisted entities/relations so UI state stays strictly aligned with SQLite.
 */
export async function syncCaseToServer(payload: {
  case_id: string;
  case_name: string;
  description: string;
  incident_type: string;
  sample_logs?: string;
  entities: any[];
  relations: any[];
  strict_relations?: boolean;
}): Promise<{
  success: boolean;
  entities?: any[];
  relations?: any[];
  skippedRelations?: number;
  droppedRelations?: Array<{ source?: string; target?: string; label?: string; reason: string }>;
  forbidden?: boolean;
  expired?: boolean;
  message?: string;
}> {
  try {
    const res = await fetch('/api/db/sync', {
      method: 'POST',
      credentials: 'same-origin',
      headers: buildSessionHeaders({ json: true, includeToken: true }),
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        success: false,
        expired: true,
        message: data?.message || 'Your session has expired. Sign in as an Investigator or Administrator to save changes.',
      };
    }
    if (res.status === 403) {
      if (getStoredToken()) void verifyCurrentSession();
      return {
        success: false,
        forbidden: true,
        message:
          data?.message ||
          'Forbidden (HTTP 403): Only Investigators and Administrators can modify evidence records in SQLite.',
      };
    }
    if (!res.ok || data?.status !== 'success') {
      return {
        success: false,
        droppedRelations: Array.isArray(data?.dropped_relations) ? data.dropped_relations : undefined,
        message: data?.message || `Failed to persist case updates to SQLite (HTTP ${res.status}).`,
      };
    }

    return {
      success: true,
      entities: Array.isArray(data.entities) ? data.entities : undefined,
      relations: Array.isArray(data.relations) ? data.relations : undefined,
      skippedRelations: typeof data.skipped_relations === 'number' ? data.skipped_relations : 0,
      droppedRelations: Array.isArray(data.dropped_relations) ? data.dropped_relations : [],
      message: data.message,
    };
  } catch (err: any) {
    return {
      success: false,
      message: err?.message || 'Connection error while synchronizing case to SQLite.',
    };
  }
}
