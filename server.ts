import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import http from 'http';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { spawn } from 'child_process';
import { createServer as createViteServer } from 'vite';
import {
  runFactGroundedInvestigation,
  runHybridDsctAnalysis,
  runDsctExplainer,
  runCharacterBuddyCompanion,
  scanForensicCaseDocument,
  classifyGeminiError,
  CaseEvidenceContext,
  BuddyWorkspacePayload,
  ScannedCaseDocumentResult,
} from './server/geminiService.js';
import { buildDeterministicCaseScan } from './server/deterministicCaseScanner.js';
import {
  buildDeterministicBuddyResponse,
  buildDeterministicDsctExplanation,
  buildDeterministicHybridSynthesis,
  buildDeterministicInvestigationResponse,
} from './server/deterministicAiFallback.js';
import {
  sendTransactionalEmail,
  getActiveEmailProvider,
  normalizeAndValidateEmail,
  buildVerificationEmailContent,
  buildCaseReportEmailContent,
} from './server/emailService.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_COOKIE_NAME = 'dera_session';

app.use(express.json({ limit: '18mb' }));

// Session token lifetime (2 hours) and revocation store
const TOKEN_TTL_MS = 2 * 60 * 60 * 1000;
const AUTH_CACHE_TTL_MS = 10 * 1000;
const MAX_LOGIN_FAILURES = 5;
const LOGIN_LOCKOUT_MS = 60 * 1000;
const LOGIN_FAILURE_WINDOW_MS = 10 * 60 * 1000;
const VERIFICATION_TOKEN_TTL_SEC = 30 * 60; // 30 minutes
const RESEND_COOLDOWN_MS = 60 * 1000; // 60 seconds between resends
const RESEND_WINDOW_MS = 10 * 60 * 1000; // 10-minute window
const RESEND_MAX_PER_WINDOW = 3;
const VERIFY_EMAIL_WINDOW_MS = 10 * 60 * 1000;
const VERIFY_EMAIL_MAX_PER_WINDOW = 15;
const REPORT_EMAIL_WINDOW_MS = 10 * 60 * 1000;
const REPORT_EMAIL_MAX_PER_WINDOW = 10;

// Failed login attempt tracker for dual-key (email + IP) rate limiting
const loginFailures = new Map<string, { count: number; lockedUntil: number; lastAttempt: number }>();
// Rate limit tracker for verification email resends
const resendRateTracker = new Map<string, { timestamps: number[]; lastSentAt: number }>();
// Rate limit tracker for verify-email token submissions (per IP)
const verifyEmailRateTracker = new Map<string, number[]>();
// Rate limit tracker for outbound case report / alert emails
const reportEmailRateTracker = new Map<string, number[]>();
// Rate limit tracker for multimodal case document scanning (per IP)
const docScanRateTracker = new Map<string, number[]>();
const DOC_SCAN_WINDOW_MS = 10 * 60 * 1000;
const DOC_SCAN_MAX_PER_WINDOW = 15;
// In-memory revoked token signatures (expires naturally after TOKEN_TTL_MS)
const revokedTokens = new Map<string, number>();
// Per-user token revocation timestamp (invalidates all tokens issued before password rotation)
const userTokenRevokedBefore = new Map<string, number>();
// Short-lived authoritative user cache keyed by user ID (always synced from SQLite)
const authoritativeUserCache = new Map<
  string,
  {
    user: {
      id: string;
      name: string;
      email: string;
      role: 'admin' | 'investigator' | 'viewer';
      email_verified: boolean;
      email_verified_at?: string | null;
      created_at?: string;
    };
    cachedAt: number;
  }
>();

const RESERVED_AUDIT_ACTIONS = new Set([
  'ACCESS_DENIED_403',
  'RBAC_DENIED',
  'USER_LOGIN',
  'USER_LOGOUT',
  'USER_REGISTERED',
  'USER_ROLE_UPDATED',
  'PASSWORD_CHANGED',
  'LOGIN_RATE_LIMITED',
  'EMAIL_RATE_LIMITED_429',
  'EMAIL_VERIFICATION_RATE_LIMITED_429',
  'SYSTEM_INITIALIZATION',
  'EMAIL_VERIFICATION_ISSUED',
  'EMAIL_VERIFICATION_SENT',
  'EMAIL_VERIFICATION_FAILED',
  'EMAIL_VERIFIED',
  'EMAIL_VERIFICATION_EXPIRED',
  'CASE_REPORT_EMAIL_SENT',
  'CASE_REPORT_EMAIL_FAILED',
  'CREATE_CASE',
  'CLONE_CASE',
  'DELETE_CASE',
  'AI_COMMIT_VERIFIED_IOC',
  'EXPORT_CASE_JSON',
  'EXPORT_CASE_CSV',
  'DEMO_DATA_SEEDED',
  'CASE_DOCUMENT_SCANNED',
]);

function normalizeEmail(email: unknown): string {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

function getClientIp(req: Request): string {
  const resolved = req.ip || req.socket?.remoteAddress || 'unknown';
  return String(resolved).replace(/^::ffff:/, '').slice(0, 64);
}

function isHttpsRequest(req: Request): boolean {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return req.secure || forwardedProto === 'https';
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

function setSessionCookie(req: Request, res: Response, token: string, expiresAt: number) {
  const maxAgeSec = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttpsRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response) {
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  ];
  if (isHttpsRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function getExpectedHost(req: Request): string {
  const raw = String(req.headers['x-forwarded-host'] || req.get('host') || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  return raw;
}

function isCookieCsrfSafe(req: Request): boolean {
  const xrw = String(req.headers['x-requested-with'] || '').trim();
  if (xrw.length > 0) return true;

  const expectedHost = getExpectedHost(req);
  if (!expectedHost) return false;

  const origin = req.headers['origin'];
  if (typeof origin === 'string' && origin.trim()) {
    try {
      const parsed = new URL(origin);
      return parsed.host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  const referer = req.headers['referer'];
  if (typeof referer === 'string' && referer.trim()) {
    try {
      const parsed = new URL(referer);
      return parsed.host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  return false;
}

function pruneRevokedTokens() {
  const now = Date.now();
  for (const [sig, exp] of revokedTokens.entries()) {
    if (exp <= now) revokedTokens.delete(sig);
  }
}

function revokeIncomingSessionIfAny(req: Request) {
  const sig = (req as any).tokenSignature as string | undefined;
  const exp = (req as any).tokenExpiresAt as number | undefined;
  if (sig) {
    revokedTokens.set(sig, exp || Date.now() + TOKEN_TTL_MS);
  }
}

function createAuthToken(user: { id: string }): { token: string; expiresAt: number } {
  const now = Date.now();
  const expiresAt = now + TOKEN_TTL_MS;
  const payload = Buffer.from(
    JSON.stringify({ id: user.id, iat: now, exp: expiresAt })
  ).toString('base64url');
  const signature = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return { token: `${payload}.${signature}`, expiresAt };
}

type TokenVerifyResult =
  | { status: 'valid'; payload: { id: string; iat: number; exp: number }; signature: string }
  | { status: 'expired' }
  | { status: 'invalid' };

function verifyAuthToken(token: string): TokenVerifyResult {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return { status: 'invalid' };
    const [payloadB64, signature] = parts;
    if (!payloadB64 || !signature) return { status: 'invalid' };

    const expected = crypto.createHmac('sha256', AUTH_SECRET).update(payloadB64).digest('base64url');
    const sigBuf = Buffer.from(signature);
    const expBuf = Buffer.from(expected);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { status: 'invalid' };
    }

    pruneRevokedTokens();
    if (revokedTokens.has(signature)) {
      return { status: 'expired' };
    }

    const decoded = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));
    if (
      !decoded ||
      typeof decoded.id !== 'string' ||
      typeof decoded.exp !== 'number' ||
      typeof decoded.iat !== 'number'
    ) {
      return { status: 'invalid' };
    }
    if (Date.now() >= decoded.exp) {
      return { status: 'expired' };
    }

    const revokedBefore = userTokenRevokedBefore.get(decoded.id);
    if (revokedBefore !== undefined && decoded.iat < revokedBefore) {
      return { status: 'expired' };
    }

    return { status: 'valid', payload: decoded, signature };
  } catch {
    return { status: 'invalid' };
  }
}

async function fetchAuthoritativeUser(
  userId: string
): Promise<{
  id: string;
  name: string;
  email: string;
  role: 'admin' | 'investigator' | 'viewer';
  email_verified: boolean;
  email_verified_at?: string | null;
  created_at?: string;
} | null> {
  const cached = authoritativeUserCache.get(userId);
  if (cached && Date.now() - cached.cachedAt < AUTH_CACHE_TTL_MS) {
    return cached.user;
  }
  try {
    const res = await runDbScript(['get_user', userId]);
    if (res?.status === 'success' && res.user) {
      const role = (['admin', 'investigator', 'viewer'].includes(res.user.role)
        ? res.user.role
        : 'viewer') as 'admin' | 'investigator' | 'viewer';
      const user = {
        id: String(res.user.id),
        name: String(res.user.name),
        email: String(res.user.email),
        role,
        email_verified: Boolean(res.user.email_verified),
        email_verified_at: res.user.email_verified_at ?? null,
        created_at: res.user.created_at,
      };
      authoritativeUserCache.set(userId, { user, cachedAt: Date.now() });
      return user;
    }
  } catch (err) {
    console.warn('Authoritative user lookup failed:', err);
  }
  return null;
}

const SAFE_HOST_REGEX = /^[a-z0-9.-]+(?::\d{1,5})?$/i;

function resolveAppBaseUrl(req: Request): string {
  const envUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envUrl && envUrl !== 'MY_APP_URL' && /^https?:\/\//i.test(envUrl)) {
    return envUrl;
  }
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  const rawHost = String(req.headers['x-forwarded-host'] || req.get('host') || '')
    .split(',')[0]
    .trim();
  const safeHost = SAFE_HOST_REGEX.test(rawHost) ? rawHost : `localhost:${PORT}`;
  return `${proto}://${safeHost}`;
}

async function issueAndSendVerificationEmail(
  user: { id: string; name: string; email: string; role: string },
  req: Request
): Promise<{
  sent: boolean;
  provider: string;
  deliveryStatus: 'sent' | 'failed' | 'unconfigured';
  expiresMinutes: number;
  message: string;
}> {
  const tokRes = await runDbScript(['create_verification_token'], {
    user_id: user.id,
    ttl_seconds: VERIFICATION_TOKEN_TTL_SEC,
  });

  if (tokRes.status !== 'success' || !tokRes.token) {
    return {
      sent: false,
      provider: getActiveEmailProvider().provider,
      deliveryStatus: 'failed',
      expiresMinutes: VERIFICATION_TOKEN_TTL_SEC / 60,
      message: tokRes.message || 'Unable to generate verification token.',
    };
  }

  const baseUrl = resolveAppBaseUrl(req);
  const verificationUrl = `${baseUrl}/?verify_token=${encodeURIComponent(tokRes.token)}`;
  const emailContent = buildVerificationEmailContent({
    recipientName: user.name,
    verificationUrl,
    verificationToken: tokRes.token,
    expiresMinutes: tokRes.expires_minutes || 30,
  });

  const sendResult = await sendTransactionalEmail({
    to: user.email,
    subject: emailContent.subject,
    text: emailContent.text,
    html: emailContent.html,
  });

  await safeRecordAuditLog({
    case_id: null,
    actor: { id: user.id, name: user.name, role: user.role },
    action: sendResult.sent ? 'EMAIL_VERIFICATION_SENT' : 'EMAIL_VERIFICATION_FAILED',
    target_type: 'email_verification',
    target_id: user.email,
    details: sendResult.sent
      ? `Verification email sent via ${sendResult.provider} to ${user.email} (messageId=${sendResult.messageId || 'n/a'}).`
      : `Verification email delivery status=${sendResult.deliveryStatus} (provider=${sendResult.provider}): ${sendResult.error || 'unknown error'}`,
  });

  return {
    sent: sendResult.sent,
    provider: sendResult.provider,
    deliveryStatus: sendResult.deliveryStatus,
    expiresMinutes: tokRes.expires_minutes || 30,
    message: sendResult.sent
      ? `Verification email sent to ${user.email}. Check your inbox and verify within ${tokRes.expires_minutes || 30} minutes.`
      : sendResult.error || 'Could not send verification email.',
  };
}

// Authentication Middleware: validates Bearer header (preferred) or HttpOnly session cookie,
// enforces CSRF origin/header checks on cookie-only state-changing routes, and resolves authoritative SQLite role.
async function authenticateToken(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers['authorization'];
  const bearerToken =
    typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : null;
  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies[SESSION_COOKIE_NAME] || null;

  const token = bearerToken || cookieToken;
  const authSource: 'bearer' | 'cookie' | null = bearerToken ? 'bearer' : cookieToken ? 'cookie' : null;

  if (!token || !authSource) {
    return next();
  }

  // Enforce CSRF check on state-changing requests authenticated solely via cookie
  if (
    authSource === 'cookie' &&
    ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase()) &&
    !isCookieCsrfSafe(req)
  ) {
    return res.status(403).json({
      status: 'error',
      code: 'CSRF_BLOCKED',
      message: 'Forbidden (HTTP 403): Cross-origin state-changing cookie request blocked.',
    });
  }

  const verified = verifyAuthToken(token);
  if (verified.status === 'expired') {
    if (authSource === 'cookie') clearSessionCookie(req, res);
    (req as any).authError = 'SESSION_EXPIRED';
    return next();
  }
  if (verified.status === 'invalid') {
    if (authSource === 'cookie') clearSessionCookie(req, res);
    (req as any).authError = 'INVALID_TOKEN';
    return next();
  }

  const dbUser = await fetchAuthoritativeUser(verified.payload.id);
  if (!dbUser) {
    if (authSource === 'cookie') clearSessionCookie(req, res);
    (req as any).authError = 'INVALID_TOKEN';
    return next();
  }

  (req as any).user = dbUser;
  (req as any).authSource = authSource;
  (req as any).rawToken = token;
  (req as any).tokenExpiresAt = verified.payload.exp;
  (req as any).tokenSignature = verified.signature;
  next();
}

app.use(authenticateToken);

// Helper to execute Python DSCT Engine
function runPythonDSCT(inputPayload: any): Promise<any> {
  return new Promise((resolve, reject) => {
    const pythonScriptPath = path.join(__dirname, 'server', 'dsct_engine.py');
    const py = spawn('python3', [pythonScriptPath]);

    let stdoutData = '';
    let stderrData = '';

    py.stdout.on('data', (chunk) => { stdoutData += chunk.toString(); });
    py.stderr.on('data', (chunk) => { stderrData += chunk.toString(); });

    py.on('close', (code) => {
      if (code !== 0) {
        console.error('Python DSCT Engine Error:', stderrData);
        return reject(new Error(stderrData || `Python script exited with code ${code}`));
      }
      try {
        const parsed = JSON.parse(stdoutData);
        resolve(parsed);
      } catch (err: any) {
        reject(new Error(`Failed to parse Python JSON output: ${err.message}`));
      }
    });

    py.stdin.write(JSON.stringify(inputPayload));
    py.stdin.end();
  });
}

// Helper to execute Python DB script with spawn-error handling and timeout guard
function runDbScript(args: string[], stdinPayload?: any, timeoutMs = 20000): Promise<any> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const py = spawn('python3', [path.join(__dirname, 'server', 'db.py'), ...args]);
    let stdout = '';
    let stderr = '';

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        py.kill('SIGTERM');
      } catch {
        // Ignore kill race
      }
      reject(new Error(`SQLite database operation '${args[0] || 'unknown'}' timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    const finish = (err: Error | null, value?: any) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(value);
    };

    py.on('error', (err) => {
      finish(new Error(`Failed to start SQLite helper process: ${err.message}`));
    });

    py.stdout.on('data', (d) => { stdout += d.toString(); });
    py.stderr.on('data', (d) => { stderr += d.toString(); });
    py.on('close', (code) => {
      if (code !== 0) {
        let errMessage = stderr.trim() || `DB script exited with code ${code}`;
        try {
          const parsedErr = JSON.parse(errMessage);
          if (parsedErr?.message) errMessage = String(parsedErr.message);
        } catch {
          // Plain text stderr
        }
        return finish(new Error(errMessage));
      }
      try {
        finish(null, JSON.parse(stdout));
      } catch (err: any) {
        finish(new Error(`Failed to parse DB output: ${err.message}`));
      }
    });

    if (stdinPayload !== undefined) {
      py.stdin.write(JSON.stringify(stdinPayload));
    }
    py.stdin.end();
  });
}

// === AUTHENTICATION & SESSION LIFECYCLE ROUTES ===

// Register (normalizes email, validates password policy, enforces least-privilege 'viewer' role)
app.post('/api/auth/register', async (req: Request, res: Response) => {
  const { name, email, password, role } = req.body || {};
  const cleanEmail = normalizeEmail(email);

  if (typeof name !== 'string' || !name.trim() || !cleanEmail || typeof password !== 'string' || !password) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Full name, email address, and password are required.',
    });
  }

  // Block client-side role self-escalation attempts explicitly with HTTP 403 + ACCESS_DENIED_403
  if (role !== undefined && role !== null && String(role).toLowerCase() !== 'viewer') {
    const actor = resolveRequestActor(req);
    const audit = await safeRecordAuditLog({
      case_id: null,
      actor,
      action: 'ACCESS_DENIED_403',
      target_type: 'auth_register',
      target_id: cleanEmail,
      details: `Blocked self-registration privilege escalation attempt (requested role='${String(role).slice(0, 30)}'). New accounts are restricted to least-privilege 'viewer' role.`,
    });
    return res.status(403).json({
      status: 'error',
      code: 'ACCESS_DENIED_403',
      message: 'Forbidden (HTTP 403): Self-registration cannot assign privileged roles. New accounts start as read-only Viewer and must be promoted by an Administrator.',
      audit,
    });
  }

  try {
    const result = await runDbScript(['register'], {
      name: name.trim(),
      email: cleanEmail,
      password,
      role: 'viewer',
    });
    if (result.status === 'error') {
      const httpStatus = result.code === 'EMAIL_EXISTS' ? 409 : 400;
      return res.status(httpStatus).json(result);
    }

    // Revoke any previously active session token when registering a new account
    revokeIncomingSessionIfAny(req);

    authoritativeUserCache.set(result.user.id, { user: result.user, cachedAt: Date.now() });
    const verificationEmail = await issueAndSendVerificationEmail(result.user, req);
    const { token, expiresAt } = createAuthToken(result.user);
    setSessionCookie(req, res, token, expiresAt);
    res.status(201).json({
      status: 'success',
      user: result.user,
      token,
      expiresAt,
      verificationEmail,
    });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: 'Unable to complete registration right now.' });
  }
});

// Login with Dual-Key Rate Limiting (normalized email + IP) & Generic Error Messages
app.post('/api/auth/login', async (req: Request, res: Response) => {
  const { email, password } = req.body || {};
  const cleanEmail = normalizeEmail(email);

  if (!cleanEmail || typeof password !== 'string' || !password) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Email address and password are required.',
    });
  }

  const now = Date.now();
  const clientIp = getClientIp(req);
  const emailKey = `email:${cleanEmail}`;
  const ipKey = `ip:${clientIp}`;

  const emailRec = loginFailures.get(emailKey);
  const ipRec = loginFailures.get(ipKey);

  // Check active lockouts (either email or IP throttled)
  const activeLockUntil = Math.max(
    emailRec && emailRec.count >= MAX_LOGIN_FAILURES && now < emailRec.lockedUntil ? emailRec.lockedUntil : 0,
    ipRec && ipRec.count >= MAX_LOGIN_FAILURES * 2 && now < ipRec.lockedUntil ? ipRec.lockedUntil : 0
  );

  if (activeLockUntil > now) {
    const retryAfterSec = Math.max(1, Math.ceil((activeLockUntil - now) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    await safeRecordAuditLog({
      case_id: null,
      actor: { id: 'usr_guest', name: 'Unauthenticated Client', role: 'viewer' },
      action: 'LOGIN_RATE_LIMITED',
      target_type: 'auth_login',
      target_id: cleanEmail,
      details: `Throttled login attempt for ${cleanEmail} (IP=${clientIp}); retry after ${retryAfterSec}s.`,
    });
    return res.status(429).json({
      status: 'error',
      code: 'RATE_LIMITED',
      retryAfterSec,
      message: `Too many failed sign-in attempts. Please wait ${retryAfterSec} seconds before trying again.`,
    });
  }

  // Clear expired lock records or stale non-locked attempt windows before evaluating
  if (
    emailRec &&
    ((emailRec.lockedUntil > 0 && now >= emailRec.lockedUntil) ||
      (emailRec.lockedUntil === 0 && now - emailRec.lastAttempt > LOGIN_FAILURE_WINDOW_MS))
  ) {
    loginFailures.delete(emailKey);
  }
  if (
    ipRec &&
    ((ipRec.lockedUntil > 0 && now >= ipRec.lockedUntil) ||
      (ipRec.lockedUntil === 0 && now - ipRec.lastAttempt > LOGIN_FAILURE_WINDOW_MS))
  ) {
    loginFailures.delete(ipKey);
  }

  try {
    const result = await runDbScript(['login'], { email: cleanEmail, password });
    if (result.status === 'error') {
      const nextEmailCount = (loginFailures.get(emailKey)?.count || 0) + 1;
      const emailLockedUntil = nextEmailCount >= MAX_LOGIN_FAILURES ? now + LOGIN_LOCKOUT_MS : 0;
      loginFailures.set(emailKey, { count: nextEmailCount, lockedUntil: emailLockedUntil, lastAttempt: now });

      const nextIpCount = (loginFailures.get(ipKey)?.count || 0) + 1;
      const ipLockedUntil = nextIpCount >= MAX_LOGIN_FAILURES * 2 ? now + LOGIN_LOCKOUT_MS : 0;
      loginFailures.set(ipKey, { count: nextIpCount, lockedUntil: ipLockedUntil, lastAttempt: now });

      if (emailLockedUntil > now || ipLockedUntil > now) {
        const retryAfterSec = Math.ceil(LOGIN_LOCKOUT_MS / 1000);
        const triggerReason = emailLockedUntil > now ? `${nextEmailCount} failed attempts for ${cleanEmail}` : `${nextIpCount} failed attempts from IP=${clientIp}`;
        res.setHeader('Retry-After', String(retryAfterSec));
        await safeRecordAuditLog({
          case_id: null,
          actor: { id: 'usr_guest', name: 'Unauthenticated Client', role: 'viewer' },
          action: 'LOGIN_RATE_LIMITED',
          target_type: 'auth_login',
          target_id: cleanEmail,
          details: `Rate limit lockout triggered after ${triggerReason}.`,
        });
        return res.status(429).json({
          status: 'error',
          code: 'RATE_LIMITED',
          retryAfterSec,
          message: `Too many failed sign-in attempts. Please wait ${retryAfterSec} seconds before trying again.`,
        });
      }

      return res.status(401).json({
        status: 'error',
        code: 'INVALID_CREDENTIALS',
        message: 'Email or password is incorrect.',
      });
    }

    // Revoke any previously active session token (e.g. when switching roles/accounts)
    revokeIncomingSessionIfAny(req);

    // Reset email failure counter on successful authentication
    loginFailures.delete(emailKey);
    authoritativeUserCache.set(result.user.id, { user: result.user, cachedAt: Date.now() });
    const { token, expiresAt } = createAuthToken(result.user);
    setSessionCookie(req, res, token, expiresAt);
    res.json({ status: 'success', user: result.user, token, expiresAt });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: 'Authentication service temporarily unavailable.' });
  }
});

// Logout (revokes current Bearer/cookie token in server memory and clears HttpOnly session cookie)
app.post('/api/auth/logout', async (req: Request, res: Response) => {
  const user = (req as any).user;
  revokeIncomingSessionIfAny(req);
  clearSessionCookie(req, res);

  if (user?.id) {
    authoritativeUserCache.delete(user.id);
    await safeRecordAuditLog({
      case_id: null,
      actor: { id: user.id, name: user.name, role: user.role },
      action: 'USER_LOGOUT',
      target_type: 'user',
      target_id: user.id,
      details: 'Session ended and server session token revoked.',
    });
  }

  res.json({ status: 'success', message: 'Signed out cleanly.' });
});

// Non-failing SPA Session Probe (restores valid HttpOnly cookie session across reloads without noisy 401s for guests)
app.get('/api/auth/session', (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  const user = (req as any).user;
  if (!user) {
    if (authError) clearSessionCookie(req, res);
    return res.json({
      authenticated: false,
      user: null,
      expired: authError === 'SESSION_EXPIRED',
    });
  }
  return res.json({
    authenticated: true,
    user,
    token: (req as any).rawToken,
    expiresAt: (req as any).tokenExpiresAt,
  });
});

// Current User Profile (authoritative DB role + expiration metadata; strictly returns HTTP 401 when unauthenticated/expired)
app.get('/api/auth/me', (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  const user = (req as any).user;
  if (!user) {
    if (authError) clearSessionCookie(req, res);
    return res.status(401).json({
      status: 'error',
      code: authError || 'UNAUTHENTICATED',
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Not authenticated.',
    });
  }
  res.json({ status: 'success', user, expiresAt: (req as any).tokenExpiresAt });
});

// Change Password (invalidates all previously issued tokens for this user and rotates to a fresh token)
app.post('/api/auth/change-password', async (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  const user = (req as any).user;
  if (!user) {
    return res.status(401).json({
      status: 'error',
      code: authError || 'UNAUTHENTICATED',
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again before changing your password.'
          : 'Authentication required to change credentials.',
    });
  }

  const { oldPassword, newPassword } = req.body || {};
  if (typeof oldPassword !== 'string' || !oldPassword || typeof newPassword !== 'string' || !newPassword) {
    return res.status(400).json({ status: 'error', message: 'Current and new passwords are required.' });
  }

  try {
    const result = await runDbScript(['change_password'], {
      user_id: user.id,
      old_password: oldPassword,
      new_password: newPassword,
    });
    if (result.status === 'error') {
      return res.status(400).json(result);
    }

    // Revoke all prior tokens for this user and rotate the active session
    revokeIncomingSessionIfAny(req);
    const rotationTime = Date.now();
    userTokenRevokedBefore.set(user.id, rotationTime);
    authoritativeUserCache.delete(user.id);

    const { token, expiresAt } = createAuthToken({ id: user.id });
    setSessionCookie(req, res, token, expiresAt);

    res.json({
      ...result,
      token,
      expiresAt,
    });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: 'Unable to update password right now.' });
  }
});

// === EMAIL VERIFICATION & CASE REPORT DELIVERY ROUTES ===

// Non-secret server email delivery status (never exposes API keys or SMTP credentials)
app.get('/api/email/status', (_req: Request, res: Response) => {
  const status = getActiveEmailProvider();
  res.json({
    configured: status.configured,
    provider: status.provider,
  });
});

// Rate-Limited Resend Verification Email
app.post('/api/auth/resend-verification', async (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  const authUser = (req as any).user as
    | { id: string; name: string; email: string; role: string; email_verified: boolean }
    | undefined;

  if (!authUser && authError) {
    return res.status(401).json({
      status: 'error',
      code: authError,
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Invalid authentication token.',
    });
  }

  const bodyEmail = normalizeAndValidateEmail(req.body?.email);
  const targetEmail = authUser ? authUser.email : bodyEmail;

  if (!targetEmail) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Please sign in or enter a valid email address to resend verification.',
    });
  }

  // Authenticated already-verified users get immediate feedback without burning rate-limit quota
  if (authUser && authUser.email_verified) {
    return res.status(400).json({
      status: 'error',
      code: 'ALREADY_VERIFIED',
      message: 'Your email address is already verified.',
    });
  }

  const now = Date.now();
  const clientIp = getClientIp(req);
  const emailRateKey = `resend_email:${targetEmail}`;
  const ipRateKey = `resend_ip:${clientIp}`;
  const rateChecks = [
    { key: emailRateKey, enforceCooldown: true, maxPerWindow: RESEND_MAX_PER_WINDOW },
    { key: ipRateKey, enforceCooldown: false, maxPerWindow: RESEND_MAX_PER_WINDOW * 2 },
  ];

  for (const { key, enforceCooldown, maxPerWindow } of rateChecks) {
    const rec = resendRateTracker.get(key) || { timestamps: [], lastSentAt: 0 };
    const recent = rec.timestamps.filter((t) => now - t < RESEND_WINDOW_MS);
    if (enforceCooldown && rec.lastSentAt && now - rec.lastSentAt < RESEND_COOLDOWN_MS) {
      const retryAfterSec = Math.max(1, Math.ceil((RESEND_COOLDOWN_MS - (now - rec.lastSentAt)) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      await safeRecordAuditLog({
        case_id: null,
        actor: authUser
          ? { id: authUser.id, name: authUser.name, role: authUser.role }
          : { id: 'usr_guest', name: 'Unauthenticated Client', role: 'viewer' },
        action: 'EMAIL_VERIFICATION_RATE_LIMITED_429',
        target_type: 'email_verification',
        target_id: targetEmail,
        details: `Cooldown HTTP 429 on resend-verification for ${targetEmail} (IP=${clientIp}); retry after ${retryAfterSec}s.`,
      });
      return res.status(429).json({
        status: 'error',
        code: 'RATE_LIMITED',
        retryAfterSec,
        message: `Please wait ${retryAfterSec} seconds before requesting another verification email.`,
      });
    }
    if (recent.length >= maxPerWindow) {
      const oldest = recent[0];
      const retryAfterSec = Math.max(1, Math.ceil((RESEND_WINDOW_MS - (now - oldest)) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      await safeRecordAuditLog({
        case_id: null,
        actor: authUser
          ? { id: authUser.id, name: authUser.name, role: authUser.role }
          : { id: 'usr_guest', name: 'Unauthenticated Client', role: 'viewer' },
        action: 'EMAIL_VERIFICATION_RATE_LIMITED_429',
        target_type: 'email_verification',
        target_id: targetEmail,
        details: `Window limit HTTP 429 on resend-verification for ${targetEmail} (IP=${clientIp}); retry after ${retryAfterSec}s.`,
      });
      return res.status(429).json({
        status: 'error',
        code: 'RATE_LIMITED',
        retryAfterSec,
        message: `Too many verification email requests. Please try again in ${retryAfterSec} seconds.`,
      });
    }
  }

  // Record attempt timestamp across both keys
  for (const key of [emailRateKey, ipRateKey]) {
    const rec = resendRateTracker.get(key) || { timestamps: [], lastSentAt: 0 };
    const recent = rec.timestamps.filter((t) => now - t < RESEND_WINDOW_MS);
    recent.push(now);
    resendRateTracker.set(key, { timestamps: recent, lastSentAt: now });
  }

  const genericUnauthResponse = {
    status: 'success',
    sent: false,
    deliveryStatus: getActiveEmailProvider().configured ? 'sent' : 'unconfigured',
    message: 'If an unverified account exists for that email address, a verification email has been processed.',
  };

  try {
    let targetUser = authUser;
    if (!targetUser) {
      const lookup = await runDbScript(['get_user_by_email'], { email: targetEmail });
      if (lookup?.status !== 'success' || !lookup.user) {
        return res.json(genericUnauthResponse);
      }
      targetUser = lookup.user;
    }

    if (!targetUser || targetUser.email_verified) {
      return res.json(genericUnauthResponse);
    }

    const delivery = await issueAndSendVerificationEmail(targetUser, req);

    // Unauthenticated requests always return a uniform response to avoid leaking account existence/status
    if (!authUser) {
      return res.json(genericUnauthResponse);
    }

    const httpStatus =
      delivery.sent ? 200 : delivery.deliveryStatus === 'unconfigured' ? 503 : 502;
    return res.status(httpStatus).json({
      status: delivery.sent ? 'success' : 'error',
      ...delivery,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: 'Unable to process verification email right now.',
    });
  }
});

// Single-use Email Verification Endpoint (POST, IP rate-limited)
app.post('/api/auth/verify-email', async (req: Request, res: Response) => {
  const now = Date.now();
  const clientIp = getClientIp(req);
  const ipKey = `verify_ip:${clientIp}`;
  const recentAttempts = (verifyEmailRateTracker.get(ipKey) || []).filter(
    (t) => now - t < VERIFY_EMAIL_WINDOW_MS
  );
  if (recentAttempts.length >= VERIFY_EMAIL_MAX_PER_WINDOW) {
    const retryAfterSec = Math.max(1, Math.ceil((VERIFY_EMAIL_WINDOW_MS - (now - recentAttempts[0])) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    await safeRecordAuditLog({
      case_id: null,
      actor: resolveRequestActor(req),
      action: 'EMAIL_VERIFICATION_RATE_LIMITED_429',
      target_type: 'email_verification',
      target_id: clientIp,
      details: `Verify-email rate limit HTTP 429 triggered for IP=${clientIp}; retry after ${retryAfterSec}s.`,
    });
    return res.status(429).json({
      status: 'error',
      code: 'RATE_LIMITED',
      retryAfterSec,
      message: `Too many verification attempts. Please wait ${retryAfterSec} seconds before trying again.`,
    });
  }
  recentAttempts.push(now);
  verifyEmailRateTracker.set(ipKey, recentAttempts);

  const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  if (!rawToken) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Verification token is required.',
    });
  }

  try {
    const result = await runDbScript(['verify_email'], { token: rawToken });
    if (result.status !== 'success') {
      return res.status(400).json(result);
    }

    if (result.user?.id) {
      authoritativeUserCache.delete(result.user.id);
    }

    return res.json({
      status: 'success',
      message: result.message,
      user: result.user,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: 'Unable to verify email token right now.',
    });
  }
});

// Redirect GET verification link clicks cleanly into SPA (avoids mail-scanner GET prefetch consuming tokens)
app.get('/api/auth/verify-email', (req: Request, res: Response) => {
  const token = typeof req.query.token === 'string' ? req.query.token.trim() : '';
  if (!token) {
    return res.redirect('/?verify_error=missing_token');
  }
  return res.redirect(`/?verify_token=${encodeURIComponent(token)}`);
});

// RBAC-Enforced Case Report / Forensic Alert Email Delivery (Admin & Investigator only)
app.post('/api/reports/send-email', async (req: Request, res: Response) => {
  const caseId = String(req.body?.caseId || 'unknown').trim().slice(0, 100);
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: caseId || null,
    targetType: 'case_report_email',
    targetId: caseId || 'unknown',
    actionDescription: 'send forensic case reports or security alerts by email',
  });
  if (!actor) return;

  const recipientEmail = normalizeAndValidateEmail(req.body?.recipientEmail);
  if (!recipientEmail) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Please provide a valid recipient email address.',
    });
  }

  const now = Date.now();
  const actorRateKey = `report_email:${actor.id}`;
  const recentSends = (reportEmailRateTracker.get(actorRateKey) || []).filter(
    (t) => now - t < REPORT_EMAIL_WINDOW_MS
  );
  if (recentSends.length >= REPORT_EMAIL_MAX_PER_WINDOW) {
    const retryAfterSec = Math.max(1, Math.ceil((REPORT_EMAIL_WINDOW_MS - (now - recentSends[0])) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    await safeRecordAuditLog({
      case_id: req.body?.caseId || null,
      actor,
      action: 'EMAIL_RATE_LIMITED_429',
      target_type: 'case_report_email',
      target_id: recipientEmail,
      details: `HTTP 429 rate limit reached for case report email to ${recipientEmail}; retry after ${retryAfterSec}s.`,
    });
    return res.status(429).json({
      status: 'error',
      code: 'RATE_LIMITED',
      retryAfterSec,
      message: `Case report email rate limit reached. Try again in ${retryAfterSec} seconds.`,
    });
  }
  recentSends.push(now);
  reportEmailRateTracker.set(actorRateKey, recentSends);

  const reportType: 'case_summary' | 'alert' =
    req.body?.reportType === 'alert' ? 'alert' : 'case_summary';
  const caseTitle = String(req.body?.caseTitle || 'Forensic Case Report').trim().slice(0, 200);
  const incidentType = String(req.body?.incidentType || 'Digital Forensic Investigation').trim().slice(0, 120);
  const description = String(req.body?.description || '').trim().slice(0, 1500);
  const customNote =
    typeof req.body?.customNote === 'string' ? req.body.customNote.trim().slice(0, 800) : undefined;
  const entityCount = Math.max(0, Math.min(100000, Number(req.body?.entityCount) || 0));
  const relationCount = Math.max(0, Math.min(100000, Number(req.body?.relationCount) || 0));

  const indirectPaths = Array.isArray(req.body?.indirectPaths)
    ? req.body.indirectPaths
        .slice(0, 12)
        .filter((p: any) => p && typeof p.source === 'string' && typeof p.target === 'string')
        .map((p: any) => ({
          source: String(p.source).slice(0, 100),
          target: String(p.target).slice(0, 100),
          hops: Math.max(1, Math.min(50, Number(p.hops) || 2)),
          path: Array.isArray(p.path) ? p.path.slice(0, 12).map((n: any) => String(n).slice(0, 100)) : [],
        }))
    : [];

  const extractedIocs = Array.isArray(req.body?.extractedIocs)
    ? req.body.extractedIocs.slice(0, 20).map((s: any) => String(s).slice(0, 140))
    : [];

  const generatedAt = new Date().toISOString();
  const content = buildCaseReportEmailContent({
    caseId,
    caseTitle,
    incidentType,
    description,
    senderName: actor.name,
    senderRole: actor.role,
    reportType,
    entityCount,
    relationCount,
    indirectPaths,
    extractedIocs,
    customNote,
    generatedAt,
  });

  const sendResult = await sendTransactionalEmail({
    to: recipientEmail,
    subject: content.subject,
    text: content.text,
    html: content.html,
  });

  const audit = await safeRecordAuditLog({
    case_id: caseId || null,
    actor,
    action: sendResult.sent ? 'CASE_REPORT_EMAIL_SENT' : 'CASE_REPORT_EMAIL_FAILED',
    target_type: reportType === 'alert' ? 'forensic_alert_email' : 'case_report_email',
    target_id: recipientEmail,
    details: `Case=${caseId}; Type=${reportType}; Recipient=${recipientEmail}; Status=${sendResult.deliveryStatus}; Provider=${sendResult.provider}${
      sendResult.messageId ? `; MessageId=${sendResult.messageId}` : ''
    }${sendResult.error ? `; Error=${sendResult.error.slice(0, 180)}` : ''}`,
  });

  if (!sendResult.sent) {
    const httpStatus = sendResult.deliveryStatus === 'unconfigured' ? 503 : 502;
    return res.status(httpStatus).json({
      status: 'error',
      deliveryStatus: sendResult.deliveryStatus,
      provider: sendResult.provider,
      message: sendResult.error || 'Failed to deliver case report email.',
      audit,
    });
  }

  return res.json({
    status: 'success',
    deliveryStatus: 'sent',
    provider: sendResult.provider,
    messageId: sendResult.messageId,
    message: `${reportType === 'alert' ? 'Forensic alert' : 'Case report summary'} sent to ${recipientEmail}.`,
    audit,
  });
});

// Admin-Only RBAC Governance Routes
app.get('/api/admin/users', async (req: Request, res: Response) => {
  const actor = await enforceAuthorizedRole(req, res, ['admin'], {
    targetType: 'admin_users',
    targetId: 'directory',
    actionDescription: 'list user accounts and RBAC roles',
  });
  if (!actor) return;

  try {
    const users = await runDbScript(['list_users']);
    res.json({ status: 'success', users });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: 'Unable to load user directory.' });
  }
});

app.post('/api/admin/users/:userId/role', async (req: Request, res: Response) => {
  const targetUserId = String(req.params.userId || '').trim();
  const actor = await enforceAuthorizedRole(req, res, ['admin'], {
    targetType: 'user_role',
    targetId: targetUserId || 'unknown',
    actionDescription: `modify RBAC role for user ${targetUserId || 'unknown'}`,
  });
  if (!actor) return;

  const newRole = typeof req.body?.role === 'string' ? req.body.role.trim().toLowerCase() : '';
  if (!['admin', 'investigator', 'viewer'].includes(newRole)) {
    return res.status(400).json({ status: 'error', message: 'Role must be admin, investigator, or viewer.' });
  }

  try {
    const result = await runDbScript(['update_role'], {
      target_user_id: targetUserId,
      new_role: newRole,
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });
    if (result.status === 'error') {
      return res.status(400).json(result);
    }
    authoritativeUserCache.delete(targetUserId);
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: 'Unable to update user role.' });
  }
});

// Audit Logs (read-only trail + authenticated non-reserved client event recording)
app.get('/api/audit-logs', async (req: Request, res: Response) => {
  try {
    const caseId = (req.query.case_id as string) || 'all';
    const rawLimit = Number(req.query.limit);
    const safeLimit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(250, Math.floor(rawLimit))) : 150;
    const logs = await runDbScript(['audit_logs', caseId, String(safeLimit)]);
    res.json(logs);
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/audit-logs', async (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  const user = (req as any).user;
  if (!user) {
    return res.status(401).json({
      status: 'error',
      code: authError || 'UNAUTHENTICATED',
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Authenticated session required to record audit entries.',
    });
  }

  const { case_id, action, target_type, target_id, details } = req.body || {};
  const cleanAction = String(action || '').trim().toUpperCase().slice(0, 64);
  if (!cleanAction || !target_type || !target_id) {
    return res.status(400).json({ status: 'error', message: 'Action, target_type, and target_id are required.' });
  }

  // Prevent forging server-reserved security/auth audit actions
  if (RESERVED_AUDIT_ACTIONS.has(cleanAction)) {
    const audit = await safeRecordAuditLog({
      case_id: case_id || null,
      actor: { id: user.id, name: user.name, role: user.role },
      action: 'ACCESS_DENIED_403',
      target_type: 'audit_log',
      target_id: cleanAction,
      details: `Blocked attempt to forge reserved security audit action '${cleanAction}' via client API.`,
    });
    return res.status(403).json({
      status: 'error',
      code: 'ACCESS_DENIED_403',
      message: 'Forbidden (HTTP 403): Reserved security audit actions can only be recorded by the server.',
      audit,
    });
  }

  try {
    await runDbScript(['log_action'], {
      case_id: typeof case_id === 'string' ? case_id.slice(0, 100) : null,
      user_id: user.id,
      user_name: user.name,
      user_role: user.role,
      action: cleanAction,
      target_type: String(target_type).slice(0, 64),
      target_id: String(target_id).slice(0, 120),
      details: String(details || '').slice(0, 500),
    });
    res.json({ status: 'success' });
  } catch (err: any) {
    res.status(500).json({ error: err.message });
  }
});

// === DSCT API Endpoints ===
app.get('/api/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok', time: new Date().toISOString(), python: 'DSCT Engine Ready' });
});

app.post('/api/dsct/analyze', async (req: Request, res: Response) => {
  try {
    const result = await runPythonDSCT(req.body);
    res.json(result);
  } catch (err: any) {
    console.error('API Error in /api/dsct/analyze:', err.message);
    res.status(500).json({ status: 'error', message: err.message });
  }
});

// SQLite Database Endpoints
app.get('/api/db/cases', async (req: Request, res: Response) => {
  try {
    const includeFull = String(req.query.include || '').toLowerCase() === 'full';
    const data = await runDbScript([includeFull ? 'get_cases_full' : 'get_cases']);
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

app.get('/api/db/cases/:caseId', async (req: Request, res: Response) => {
  const caseId = String(req.params.caseId || '').trim().slice(0, 100);
  if (!caseId) {
    return res.status(400).json({ status: 'error', code: 'VALIDATION_ERROR', message: 'Case ID is required.' });
  }
  try {
    const data = await runDbScript(['get_case', caseId]);
    if (!data || !data.case) {
      return res.status(404).json({
        status: 'error',
        code: 'NOT_FOUND',
        message: `Forensic case '${caseId}' was not found in SQLite.`,
      });
    }
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

app.get('/api/db/compare/:caseId', async (req: Request, res: Response) => {
  const caseId = String(req.params.caseId || '').trim().slice(0, 100);
  if (!caseId) {
    return res.status(400).json({ status: 'error', code: 'VALIDATION_ERROR', message: 'Case ID is required.' });
  }
  try {
    const data = await runDbScript(['compare', caseId]);
    if (data?.status === 'error') {
      const code = data?.code === 'NOT_FOUND' ? 404 : 400;
      return res.status(code).json(data);
    }
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

app.get('/api/db/benchmark', async (_req: Request, res: Response) => {
  try {
    const data = await runDbScript(['benchmark']);
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

// Authoritative actor resolution: strictly trusts verified DB-backed Bearer session, NEVER client X-Actor-* headers
function resolveRequestActor(req: Request): { id: string; name: string; role: 'admin' | 'investigator' | 'viewer'; verified: boolean } {
  const tokenUser = (req as any).user;
  if (tokenUser && typeof tokenUser.role === 'string') {
    const role = (['admin', 'investigator', 'viewer'].includes(tokenUser.role) ? tokenUser.role : 'viewer') as
      | 'admin'
      | 'investigator'
      | 'viewer';
    return {
      id: String(tokenUser.id || 'usr_authenticated').slice(0, 80),
      name: String(tokenUser.name || tokenUser.email || 'Authenticated Investigator').slice(0, 120),
      role,
      verified: true,
    };
  }
  return {
    id: 'usr_guest',
    name: 'Guest Viewer',
    role: 'viewer',
    verified: false,
  };
}

async function safeRecordAuditLog(entry: {
  case_id?: string | null;
  actor: { id: string; name: string; role: string };
  action: string;
  target_type: string;
  target_id: string;
  details: string;
}): Promise<{ action: string; actorName: string; actorRole: string; recordedAt: string; persisted: boolean }> {
  const recordedAt = new Date().toISOString();
  let persisted = false;
  try {
    await runDbScript(['log_action'], {
      case_id: entry.case_id || null,
      user_id: entry.actor.id,
      user_name: entry.actor.name,
      user_role: entry.actor.role,
      action: entry.action,
      target_type: entry.target_type,
      target_id: entry.target_id,
      details: entry.details.slice(0, 500),
    });
    persisted = true;
  } catch (err) {
    console.warn('Audit log write warning:', err);
  }
  return {
    action: entry.action,
    actorName: entry.actor.name,
    actorRole: entry.actor.role,
    recordedAt,
    persisted,
  };
}

// Unified server-side RBAC gate for write/mutation/admin routes
async function enforceAuthorizedRole(
  req: Request,
  res: Response,
  allowedRoles: Array<'admin' | 'investigator'>,
  meta: { caseId?: string | null; targetType: string; targetId: string; actionDescription: string }
): Promise<{ id: string; name: string; role: 'admin' | 'investigator' | 'viewer'; verified: boolean } | null> {
  const authError = (req as any).authError as string | undefined;
  const actor = resolveRequestActor(req);

  if (!actor.verified && authError) {
    res.status(401).json({
      status: 'error',
      code: authError,
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Invalid authentication token. Please sign in again.',
    });
    return null;
  }

  if (!actor.verified || !allowedRoles.includes(actor.role as 'admin' | 'investigator')) {
    const audit = await safeRecordAuditLog({
      case_id: meta.caseId || null,
      actor,
      action: 'ACCESS_DENIED_403',
      target_type: meta.targetType,
      target_id: meta.targetId,
      details: `Blocked unauthorized attempt to ${meta.actionDescription} by ${actor.name} (role=${actor.role}, verified=${actor.verified}) at ${new Date().toISOString()}.`,
    });
    res.status(403).json({
      status: 'error',
      code: 'ACCESS_DENIED_403',
      message: actor.verified
        ? `Forbidden (HTTP 403): ${actor.role} role does not have permission to ${meta.actionDescription}.`
        : `Forbidden (HTTP 403): Read-only Guest Viewer cannot ${meta.actionDescription}. Sign in as an Investigator or Administrator.`,
      audit,
    });
    return null;
  }

  return actor;
}

// Sync Case with Authoritative Server-Side RBAC Check (Investigator or Admin only)
app.post('/api/db/sync', async (req: Request, res: Response) => {
  const caseId = String(req.body?.case_id || '').trim().slice(0, 100);
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: caseId || null,
    targetType: 'case_sync',
    targetId: caseId || 'unknown',
    actionDescription: 'sync or modify case records in SQLite',
  });
  if (!actor) return;

  if (!caseId) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'A valid case_id is required to synchronize case records.',
    });
  }

  const rawEntities = req.body?.entities;
  const rawRelations = req.body?.relations;
  if (rawEntities !== undefined && (!Array.isArray(rawEntities) || rawEntities.length > 200)) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Entities must be an array of at most 200 items.',
    });
  }
  if (rawRelations !== undefined && (!Array.isArray(rawRelations) || rawRelations.length > 500)) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Relations must be an array of at most 500 items.',
    });
  }

  try {
    const data = await runDbScript(['sync'], {
      ...(req.body || {}),
      case_id: caseId,
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });
    if (data?.status !== 'success') {
      const statusCode = data?.code === 'VALIDATION_ERROR' ? 400 : 500;
      return res.status(statusCode).json({
        status: 'error',
        code: data?.code || 'SYNC_FAILED',
        message: data?.message || 'Failed to synchronize case in SQLite.',
        ...(Array.isArray(data?.dropped_relations) ? { dropped_relations: data.dropped_relations } : {}),
      });
    }
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

// Create New Case with Authoritative Server-Side RBAC Check (Investigator or Admin only)
app.post('/api/db/cases', async (req: Request, res: Response) => {
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: null,
    targetType: 'case',
    targetId: 'new_case',
    actionDescription: 'create a new forensic case file',
  });
  if (!actor) return;

  const { title, incidentType, description, sampleLogs, entities, relations } = req.body || {};
  const cleanTitle = typeof title === 'string' ? title.trim() : '';
  const cleanIncidentType = typeof incidentType === 'string' ? incidentType.trim() : '';
  const cleanDescription = typeof description === 'string' ? description.trim() : '';
  const cleanSampleLogs = typeof sampleLogs === 'string' ? sampleLogs : '';

  if (cleanTitle.length < 3 || cleanTitle.length > 120) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Case title must be between 3 and 120 characters.',
    });
  }
  if (cleanIncidentType.length < 2 || cleanIncidentType.length > 100) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Incident classification must be between 2 and 100 characters.',
    });
  }
  if (cleanDescription.length > 1000) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Case description must be 1,000 characters or fewer.',
    });
  }
  if (cleanSampleLogs.length > 20000) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Initial forensic logs must be 20,000 characters or fewer.',
    });
  }
  if (entities !== undefined && (!Array.isArray(entities) || entities.length > 100)) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Initial entities must be an array of at most 100 items.',
    });
  }
  if (relations !== undefined && (!Array.isArray(relations) || relations.length > 250)) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Initial relations must be an array of at most 250 items.',
    });
  }

  try {
    const result = await runDbScript(['create_case'], {
      title: cleanTitle,
      incidentType: cleanIncidentType,
      description: cleanDescription,
      sampleLogs: cleanSampleLogs,
      entities: Array.isArray(entities) ? entities : [],
      relations: Array.isArray(relations) ? relations : [],
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });

    if (result?.status !== 'success' || !result?.case) {
      const statusCode = result?.code === 'VALIDATION_ERROR' ? 400 : 500;
      return res.status(statusCode).json({
        status: 'error',
        code: result?.code || 'CREATE_CASE_FAILED',
        message: result?.message || 'Failed to create forensic case.',
      });
    }

    return res.status(201).json({
      status: 'success',
      case: result.case,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: err?.message || 'Failed to persist new case in SQLite.',
    });
  }
});

// Clone Case with Authoritative Server-Side RBAC Check (Investigator or Admin only)
app.post('/api/db/cases/:caseId/clone', async (req: Request, res: Response) => {
  const sourceCaseId = String(req.params.caseId || '').trim().slice(0, 100);
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: sourceCaseId || null,
    targetType: 'case',
    targetId: sourceCaseId || 'unknown',
    actionDescription: 'clone a forensic case file',
  });
  if (!actor) return;

  const newTitle = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 120) : '';
  const sourceCase = req.body?.sourceCase && typeof req.body.sourceCase === 'object' ? req.body.sourceCase : undefined;

  try {
    const result = await runDbScript(['clone_case'], {
      source_case_id: sourceCaseId,
      new_title: newTitle || undefined,
      sourceCase,
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });

    if (result?.status !== 'success' || !result?.case) {
      const statusCode =
        result?.code === 'NOT_FOUND' ? 404 : result?.code === 'VALIDATION_ERROR' ? 400 : 500;
      return res.status(statusCode).json({
        status: 'error',
        code: result?.code || 'CLONE_CASE_FAILED',
        message: result?.message || 'Failed to clone forensic case.',
      });
    }

    return res.status(201).json({
      status: 'success',
      case: result.case,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: err?.message || 'Failed to clone case in SQLite.',
    });
  }
});

// Delete Case with Authoritative Server-Side RBAC Check (Investigator or Admin only)
app.delete('/api/db/cases/:caseId', async (req: Request, res: Response) => {
  const caseId = String(req.params.caseId || '').trim().slice(0, 100);
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: caseId || null,
    targetType: 'case',
    targetId: caseId || 'unknown',
    actionDescription: 'delete a forensic case file',
  });
  if (!actor) return;

  if (!caseId) {
    return res.status(400).json({ status: 'error', message: 'Case ID is required.' });
  }

  try {
    const result = await runDbScript(['delete_case'], {
      case_id: caseId,
      case_title: typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 120) : undefined,
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });

    if (result?.status !== 'success') {
      const statusCode =
        result?.code === 'LAST_CASE_PROTECTED' || result?.code === 'VALIDATION_ERROR' ? 400 : 500;
      return res.status(statusCode).json({
        status: 'error',
        code: result?.code || 'DELETE_CASE_FAILED',
        message: result?.message || 'Failed to delete forensic case.',
      });
    }

    return res.json({
      status: 'success',
      deletedId: result.deleted_id,
      title: result.title,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: err?.message || 'Failed to delete case in SQLite.',
    });
  }
});

// Safe Demo Data Seed / Reset with Authoritative Server-Side RBAC Check (Investigator or Admin only)
app.post('/api/db/seed-demo', async (req: Request, res: Response) => {
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: null,
    targetType: 'demo_dataset',
    targetId: 'canonical_demo_cases',
    actionDescription: 'restore or reset sample forensic demo cases and audit baseline',
  });
  if (!actor) return;

  try {
    const result = await runDbScript(['seed_demo'], {
      actor_id: actor.id,
      actor_name: actor.name,
      actor_role: actor.role,
    });

    if (result?.status !== 'success') {
      return res.status(500).json({
        status: 'error',
        code: result?.code || 'SEED_DEMO_FAILED',
        message: result?.message || 'Failed to restore demo forensic cases.',
      });
    }

    return res.json({
      status: 'success',
      restoredCaseIds: result.restored_case_ids || [],
      restoredCases: result.restored_cases || [],
      totalCases: result.total_cases ?? 0,
      preservedCustomCases: result.preserved_custom_cases ?? 0,
      message: result.message || 'Demo forensic cases restored cleanly.',
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: err?.message || 'Failed to restore demo dataset in SQLite.',
    });
  }
});

// Audited Forensic Case Snapshot Export (JSON / CSV) — preserves read-only Viewer access while logging authoritative actor & role
app.post('/api/db/cases/:caseId/export-audit', async (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  if (authError) {
    return res.status(401).json({
      status: 'error',
      code: authError,
      message:
        authError === 'SESSION_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Invalid authentication token.',
    });
  }

  const caseId = String(req.params.caseId || '').trim().slice(0, 100);
  const rawFormat = String(req.body?.format || '').trim().toLowerCase();
  if (!caseId || (rawFormat !== 'json' && rawFormat !== 'csv')) {
    return res.status(400).json({
      status: 'error',
      code: 'VALIDATION_ERROR',
      message: 'Valid caseId and format ("json" or "csv") are required.',
    });
  }

  const actor = resolveRequestActor(req);
  const filename = String(req.body?.filename || `${caseId}_snapshot.${rawFormat}`)
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .slice(0, 140);
  const caseTitle = String(req.body?.caseTitle || caseId).trim().slice(0, 140);
  const entityCount = Math.max(0, Math.min(100000, Number(req.body?.entityCount) || 0));
  const relationCount = Math.max(0, Math.min(100000, Number(req.body?.relationCount) || 0));
  const indirectPathCount = Math.max(0, Math.min(100000, Number(req.body?.indirectPathCount) || 0));
  const includesDsct = Boolean(req.body?.includesDsctContext);

  const action = rawFormat === 'json' ? 'EXPORT_CASE_JSON' : 'EXPORT_CASE_CSV';
  const details = [
    `Exported ${rawFormat.toUpperCase()} snapshot "${filename}" for "${caseTitle}"`,
    `(${entityCount} entities, ${relationCount} relations`,
    includesDsct ? `, ${indirectPathCount} R+ paths + DSCT context)` : ')',
  ].join(' ');

  const audit = await safeRecordAuditLog({
    case_id: caseId,
    actor: { id: actor.id, name: actor.name, role: actor.role },
    action,
    target_type: 'case_snapshot',
    target_id: caseId,
    details,
  });

  return res.json({
    status: 'success',
    action,
    audit,
  });
});

// === DOCUMENT-FIRST CASE REPORT INTAKE SCANNER (PDF, Images, DOCX/ODT, TXT/LOG/MD/CSV/JSON, Full Written Text) ===

const MAX_SCAN_FILE_BYTES = 10 * 1024 * 1024; // 10 MB decoded file limit
const MULTIMODAL_SCAN_MIMES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);
const OFFICE_DOC_MIMES = new Set([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.oasis.opendocument.text',
]);
const TEXT_DOC_MIMES = new Set([
  'text/plain',
  'text/markdown',
  'text/csv',
  'text/x-log',
  'application/json',
  'message/rfc822',
]);

function inferMimeFromFilename(filename: string, rawMime: string): string {
  const cleanMime = String(rawMime || '').split(';')[0].trim().toLowerCase();
  if (MULTIMODAL_SCAN_MIMES.has(cleanMime) || OFFICE_DOC_MIMES.has(cleanMime) || TEXT_DOC_MIMES.has(cleanMime)) {
    return cleanMime;
  }
  const ext = path.extname(filename).toLowerCase();
  if (ext === '.pdf') return 'application/pdf';
  if (ext === '.png') return 'image/png';
  if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
  if (ext === '.webp') return 'image/webp';
  if (ext === '.gif') return 'image/gif';
  if (ext === '.docx') return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  if (ext === '.odt') return 'application/vnd.oasis.opendocument.text';
  if (ext === '.md') return 'text/markdown';
  if (ext === '.csv') return 'text/csv';
  if (ext === '.json') return 'application/json';
  if (ext === '.txt' || ext === '.log' || ext === '.eml' || ext === '.rtf') return 'text/plain';
  return cleanMime || 'application/octet-stream';
}

function verifyMagicBytes(buf: Buffer, mime: string): boolean {
  if (buf.length < 4) return false;
  if (mime === 'application/pdf') {
    return buf.subarray(0, 5).toString('ascii') === '%PDF-';
  }
  if (mime === 'image/png') {
    return (
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    );
  }
  if (mime === 'image/jpeg') {
    return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  }
  if (mime === 'image/webp') {
    return (
      buf.length >= 12 &&
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  if (mime === 'image/gif') {
    const hdr = buf.subarray(0, 6).toString('ascii');
    return hdr === 'GIF87a' || hdr === 'GIF89a';
  }
  if (OFFICE_DOC_MIMES.has(mime)) {
    return buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05);
  }
  return true;
}

function extractOfficeDocumentText(
  base64Data: string,
  mode: 'office' | 'pdf' = 'office'
): Promise<{ status: string; text?: string; message?: string }> {
  return new Promise((resolve, reject) => {
    const py = spawn('python3', [path.join(__dirname, 'server', 'doc_extract.py')]);
    let stdout = '';
    let stderr = '';
    py.stdout.on('data', (d) => {
      stdout += d.toString();
    });
    py.stderr.on('data', (d) => {
      stderr += d.toString();
    });
    py.on('error', (err) => reject(err));
    py.on('close', () => {
      try {
        resolve(JSON.parse(stdout || '{}'));
      } catch {
        reject(new Error(stderr || 'Unable to parse document contents.'));
      }
    });
    py.stdin.write(JSON.stringify({ base64: base64Data, mode }));
    py.stdin.end();
  });
}

app.post('/api/cases/scan-document', async (req: Request, res: Response) => {
  const authError = (req as any).authError as string | undefined;
  if (authError) {
    return res.status(401).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message:
          authError === 'SESSION_EXPIRED'
            ? 'Your session has expired. Please sign in again.'
            : 'Invalid authentication token. Please sign in again.',
        retryable: false,
      },
    });
  }

  // Per-IP rate limit to protect multimodal scanning resources
  const ipKey = getClientIp(req);
  const now = Date.now();
  const recent = (docScanRateTracker.get(ipKey) || []).filter((ts) => now - ts < DOC_SCAN_WINDOW_MS);
  if (recent.length >= DOC_SCAN_MAX_PER_WINDOW) {
    const retryAfterSec = Math.max(10, Math.ceil((DOC_SCAN_WINDOW_MS - (now - recent[0])) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    return res.status(429).json({
      status: 'error',
      code: 'RATE_LIMITED',
      retryAfterSec,
      error: {
        code: 'RATE_LIMITED',
        message: `Document scan rate limit reached. Wait ${retryAfterSec} seconds before scanning another case report.`,
        retryable: true,
        retryAfterSec,
      },
    });
  }
  recent.push(now);
  docScanRateTracker.set(ipKey, recent);

  const actor = resolveRequestActor(req);
  const { writtenText, file } = req.body || {};

  const cleanWrittenText = typeof writtenText === 'string' ? writtenText.replace(/\0/g, '').trim() : '';
  if (cleanWrittenText.length > 120000) {
    return res.status(400).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Written case document exceeds the 120,000-character limit. Trim or upload as a file.',
        retryable: false,
      },
    });
  }

  let fileName: string | undefined;
  let resolvedMime: string | undefined;
  let inlineBase64: string | undefined;
  let inlineMimeType: string | undefined;
  let extractedDocText: string | undefined;

  if (file && typeof file === 'object') {
    const rawName = typeof file.name === 'string' ? file.name.trim() : '';
    const safeBaseName = path.basename(rawName).replace(/[^a-zA-Z0-9._ -]/g, '_').slice(0, 120) || 'uploaded_case_doc';
    const rawBase64 = typeof file.base64 === 'string' ? file.base64.trim() : '';

    if (!rawBase64) {
      return res.status(400).json({
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Uploaded file payload is empty.',
          retryable: false,
        },
      });
    }

    const strippedB64 = rawBase64.replace(/^data:[^;]+;base64,/, '');
    const buf = Buffer.from(strippedB64, 'base64');
    if (buf.length === 0) {
      return res.status(400).json({
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Uploaded file could not be decoded.',
          retryable: false,
        },
      });
    }
    if (buf.length > MAX_SCAN_FILE_BYTES) {
      return res.status(413).json({
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Uploaded file exceeds the 10 MB safety limit.',
          retryable: false,
        },
      });
    }

    const mime = inferMimeFromFilename(safeBaseName, String(file.mimeType || ''));
    if (!MULTIMODAL_SCAN_MIMES.has(mime) && !OFFICE_DOC_MIMES.has(mime) && !TEXT_DOC_MIMES.has(mime)) {
      return res.status(400).json({
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message:
            'Unsupported file type. Upload a PDF, Word/ODT document (.docx, .odt), image (PNG, JPG, WEBP, GIF), or text/log file (.txt, .md, .csv, .json, .log, .eml).',
          retryable: false,
        },
      });
    }

    if (!verifyMagicBytes(buf, mime)) {
      return res.status(400).json({
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message: `File header does not match declared ${mime} format. Please upload an intact PDF, image, or document file.`,
          retryable: false,
        },
      });
    }

    fileName = safeBaseName;
    resolvedMime = mime;

    if (MULTIMODAL_SCAN_MIMES.has(mime)) {
      inlineBase64 = strippedB64;
      inlineMimeType = mime;
    } else if (OFFICE_DOC_MIMES.has(mime)) {
      try {
        const docRes = await extractOfficeDocumentText(strippedB64);
        if (docRes.status !== 'success' || !docRes.text?.trim()) {
          return res.status(400).json({
            status: 'error',
            error: {
              code: 'VALIDATION_ERROR',
              message: docRes.message || 'No readable text found inside the uploaded Office document.',
              retryable: false,
            },
          });
        }
        extractedDocText = docRes.text;
      } catch (err: any) {
        return res.status(400).json({
          status: 'error',
          error: {
            code: 'VALIDATION_ERROR',
            message: err?.message || 'Unable to extract text from uploaded Office document.',
            retryable: false,
          },
        });
      }
    } else {
      extractedDocText = buf.toString('utf-8').replace(/\0/g, '').trim().slice(0, 100000);
    }
  }

  if (!inlineBase64 && !extractedDocText && cleanWrittenText.length < 20) {
    return res.status(400).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Upload a case file (PDF, document, image) or paste at least 20 characters of case history before scanning.',
        retryable: false,
      },
    });
  }

  try {
    let scanned: ScannedCaseDocumentResult;
    let usedDeterministicFallback = false;

    try {
      scanned = await scanForensicCaseDocument({
        writtenText: cleanWrittenText || undefined,
        extractedDocText,
        fileName,
        fileMimeType: resolvedMime,
        inlineBase64,
        inlineMimeType,
      });
    } catch (scanErr: unknown) {
      const classified = classifyGeminiError(scanErr);
      if (classified.code !== 'RATE_LIMITED') {
        throw scanErr;
      }

      // Graceful HTTP 429 / quota fallback: extract embedded PDF text safely in-memory if needed,
      // then run deterministic entity/relation/timeline/IOC extraction so the investigator is never blocked.
      let fallbackDocText = extractedDocText;
      if (!fallbackDocText && resolvedMime === 'application/pdf' && inlineBase64) {
        try {
          const pdfRes = await extractOfficeDocumentText(inlineBase64, 'pdf');
          if (pdfRes.status === 'success' && pdfRes.text?.trim()) {
            fallbackDocText = pdfRes.text;
          }
        } catch {
          // Non-blocking: scanned/image-only PDFs still produce an editable fallback intake
        }
      }

      scanned = buildDeterministicCaseScan({
        writtenText: cleanWrittenText || undefined,
        extractedDocText: fallbackDocText,
        fileName,
        fileMimeType: resolvedMime,
        retryAfterSec: classified.retryAfterSec,
        rateLimitReason: classified.message,
      });
      usedDeterministicFallback = true;
    }

    // Run deterministic Python DSCT pre-check so the review screen immediately reports R+ multi-hop paths & Regex IOCs
    let dsctPreview: {
      indirectPathsCount: number;
      regexIocCount: number;
      sampleIndirectChains: Array<{ source: string; target: string; hops: number; path: string[] }>;
    } | null = null;

    if (scanned.entities.length > 0) {
      try {
        const det = await runPythonDSCT({
          entities: scanned.entities,
          relations: scanned.relations,
          logs_text: scanned.sampleLogs || '',
          dfa_sequence: 's a l e x',
          cfg_line: '2026-03-24T14:32:00 [ALERT] user:alice accessed file:passwords.kdbx | ip=192.168.1.105',
          pda_input: '{ [ ( payload.kdbx ) ] }',
        });
        const indirect = Array.isArray(det?.relations_and_closure?.indirect_connections)
          ? det.relations_and_closure.indirect_connections
          : [];
        const regexIocCount = Object.values(det?.regex_analysis || {}).reduce(
          (sum: number, cat: any) => sum + (Number(cat?.count) || 0),
          0
        );
        dsctPreview = {
          indirectPathsCount: indirect.length,
          regexIocCount,
          sampleIndirectChains: indirect.slice(0, 5).map((p: any) => ({
            source: p.source,
            target: p.target,
            hops: p.hops,
            path: p.path,
          })),
        };
      } catch {
        // Non-blocking preview check
      }
    }

    const modeTag = usedDeterministicFallback ? ' [deterministic 429 fallback]' : '';
    const audit = await safeRecordAuditLog({
      case_id: null,
      actor: { id: actor.id, name: actor.name, role: actor.role },
      action: 'CASE_DOCUMENT_SCANNED',
      target_type: 'case_intake',
      target_id: fileName || 'written_case_report',
      details: `Scanned ${fileName ? `"${fileName}" (${resolvedMime})` : 'written case report'}${modeTag} -> "${scanned.title}" (${scanned.entities.length} entities, ${scanned.relations.length} links${dsctPreview ? `, ${dsctPreview.indirectPathsCount} R+ paths, ${dsctPreview.regexIocCount} IOCs` : ''})`,
    });

    return res.json({
      status: 'success',
      scan: scanned,
      dsctPreview,
      audit,
    });
  } catch (err: unknown) {
    const aiErr = classifyGeminiError(err);
    await safeRecordAuditLog({
      case_id: null,
      actor: { id: actor.id, name: actor.name, role: actor.role },
      action: 'AI_REQUEST_FAILED',
      target_type: 'case_intake',
      target_id: fileName || 'written_case_report',
      details: `Case document scan failed (${aiErr.code}): ${aiErr.message.slice(0, 180)}`,
    });
    const httpStatus = aiErr.code === 'RATE_LIMITED' ? 429 : aiErr.code === 'MISSING_API_KEY' ? 503 : 502;
    return res.status(httpStatus).json({ status: 'error', error: aiErr });
  }
});

// === FACT-GROUNDED AI & HYBRID DSCT ROUTES (Server-Side Gemini API) ===

const ALLOWED_INVESTIGATE_MODES = new Set([
  'case_summary',
  'path_explanation',
  'anomaly_hypotheses',
  'custom_question',
]);

const ALLOWED_EXPLAIN_TOPICS = new Set([
  'warshall_step',
  'relation_properties',
  'selected_path',
  'quotient_partition',
  'function_bijectivity',
  'nfa_to_dfa',
]);

// 1. Fact-Grounded Investigation Assistant (Summaries, Path Proof, Anomaly Hypotheses, Q&A)
app.post('/api/ai/investigate', async (req: Request, res: Response) => {
  const actor = resolveRequestActor(req);
  const { mode, context, question, selectedPath, auditActionOverride } = req.body || {};

  if (!mode || !ALLOWED_INVESTIGATE_MODES.has(mode) || !context || typeof context !== 'object') {
    return res.status(400).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Invalid investigation mode or missing active case evidence context.',
        retryable: false,
      },
    });
  }

  const caseContext = context as CaseEvidenceContext;
  const auditAction =
    auditActionOverride === 'AI_CASE_REPORT_BRIEF'
      ? 'AI_CASE_REPORT_BRIEF'
      : `AI_INVESTIGATION_${String(mode).toUpperCase()}`;

  try {
    let result;
    let fallbackTag = '';
    try {
      result = await runFactGroundedInvestigation({
        mode,
        context: caseContext,
        question: typeof question === 'string' ? question.slice(0, 800) : undefined,
        selectedPath: selectedPath && typeof selectedPath === 'object' ? selectedPath : undefined,
      });
    } catch (aiCallErr: unknown) {
      const classified = classifyGeminiError(aiCallErr);
      if (classified.code !== 'RATE_LIMITED') throw aiCallErr;
      result = buildDeterministicInvestigationResponse({
        mode,
        context: caseContext,
        question: typeof question === 'string' ? question.slice(0, 800) : undefined,
        selectedPath: selectedPath && typeof selectedPath === 'object' ? selectedPath : undefined,
      });
      fallbackTag = ' [deterministic-429-fallback]';
    }

    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: auditAction,
      target_type: 'ai_investigation',
      target_id: caseContext.caseId || 'active_case',
      details: `Model=${result.model}${fallbackTag}; Mode=${mode}; Observations=${result.observedEvidence.length}; Hypotheses=${result.investigativeHypotheses.length}; CitedIDs=${result.citedIds.slice(0, 8).join(',')}`,
    });

    return res.json({ status: 'success', result, audit });
  } catch (err: unknown) {
    const aiErr = classifyGeminiError(err);
    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: 'AI_REQUEST_FAILED',
      target_type: 'ai_investigation',
      target_id: caseContext.caseId || 'active_case',
      details: `Mode=${mode}; ErrorCode=${aiErr.code}; Message=${aiErr.message.slice(0, 180)}`,
    });
    const httpStatus = aiErr.code === 'RATE_LIMITED' ? 429 : aiErr.code === 'MISSING_API_KEY' ? 503 : 502;
    return res.status(httpStatus).json({ status: 'error', error: aiErr, audit });
  }
});

// 2. Hybrid AI + Deterministic DSCT Analyzer (Regex IOCs, DFA, CFG, PDA)
app.post('/api/ai/hybrid-analyze', async (req: Request, res: Response) => {
  const actor = resolveRequestActor(req);
  const { context, entities, relations, logs_text, dfa_sequence, cfg_line, pda_input } = req.body || {};

  if (!context || !Array.isArray(entities) || !Array.isArray(relations)) {
    return res.status(400).json({
      status: 'error',
      message: 'Missing active case context, entities, or relations for hybrid DSCT analysis.',
    });
  }

  const caseContext = context as CaseEvidenceContext;
  const safeLogs = typeof logs_text === 'string' ? logs_text.slice(0, 20000) : '';
  const safeDfa = typeof dfa_sequence === 'string' && dfa_sequence.trim() ? dfa_sequence.trim().slice(0, 200) : 's a l e x';
  const safeCfg =
    typeof cfg_line === 'string' && cfg_line.trim()
      ? cfg_line.trim().slice(0, 500)
      : '2026-03-24T14:32:00 [ALERT] user:alice accessed file:passwords.kdbx | ip=192.168.1.105';
  const safePda = typeof pda_input === 'string' && pda_input.trim() ? pda_input.trim().slice(0, 300) : '{ [ ( payload.kdbx ) ] }';

  // Step 1: Always run deterministic Python DSCT engine first so results are reproducible
  let deterministic: any;
  try {
    deterministic = await runPythonDSCT({
      entities,
      relations,
      dfa_sequence: safeDfa,
      logs_text: safeLogs,
      cfg_line: safeCfg,
      pda_input: safePda,
    });
  } catch (err: any) {
    return res.status(500).json({
      status: 'error',
      message: `Deterministic Python DSCT engine failed: ${err?.message || 'Unknown error'}`,
    });
  }

  // Step 2: Run Gemini synthesis grounded strictly in deterministic DSCT outputs + case context
  const totalIocs = Object.values(deterministic.regex_analysis || {}).reduce(
    (sum: number, item: any) => sum + (item?.count || 0),
    0
  );

  try {
    let ai;
    let fallbackTag = '';
    try {
      ai = await runHybridDsctAnalysis({
        context: caseContext,
        submittedLogs: safeLogs,
        submittedDfaSequence: safeDfa,
        submittedCfgLine: safeCfg,
        submittedPdaInput: safePda,
        deterministicOutputs: {
          regex_analysis: deterministic.regex_analysis,
          dfa_analysis: deterministic.dfa_analysis,
          cfg_analysis: deterministic.cfg_analysis,
          pda_analysis: deterministic.pda_analysis,
        },
      });
    } catch (aiCallErr: unknown) {
      const classified = classifyGeminiError(aiCallErr);
      if (classified.code !== 'RATE_LIMITED') throw aiCallErr;
      ai = buildDeterministicHybridSynthesis({
        context: caseContext,
        submittedDfaSequence: safeDfa,
        submittedPdaInput: safePda,
        deterministicOutputs: {
          regex_analysis: deterministic.regex_analysis,
          dfa_analysis: deterministic.dfa_analysis,
          cfg_analysis: deterministic.cfg_analysis,
          pda_analysis: deterministic.pda_analysis,
        },
      });
      fallbackTag = ' [deterministic-429-fallback]';
    }

    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: 'AI_HYBRID_DSCT_ANALYSIS',
      target_type: 'hybrid_dsct',
      target_id: caseContext.caseId || 'active_case',
      details: `Model=${ai.model}${fallbackTag}; RegexIOCs=${totalIocs}; DFA=${deterministic.dfa_analysis?.is_accepted ? 'ACCEPT' : 'REJECT'}(${deterministic.dfa_analysis?.final_state}); PDA=${deterministic.pda_analysis?.is_accepted ? 'VALID' : 'REJECT'}`,
    });

    return res.json({ status: 'success', deterministic, ai, aiError: null, audit });
  } catch (err: unknown) {
    // Graceful non-blocking degradation: deterministic DSCT results still succeed!
    const aiError = classifyGeminiError(err);
    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: 'AI_HYBRID_PARTIAL_FALLBACK',
      target_type: 'hybrid_dsct',
      target_id: caseContext.caseId || 'active_case',
      details: `Deterministic DSCT succeeded; AI unavailable (${aiError.code}): ${aiError.message.slice(0, 160)}`,
    });

    return res.json({
      status: 'partial',
      deterministic,
      ai: null,
      aiError,
      audit,
    });
  }
});

// 3. Plain-Language Grounded DSCT Math & Path Explainer (Warshall Pivot, Equivalence/Poset, Selected Path)
app.post('/api/ai/explain-dsct', async (req: Request, res: Response) => {
  const actor = resolveRequestActor(req);
  const { topic, context, payload, question } = req.body || {};

  if (!topic || !ALLOWED_EXPLAIN_TOPICS.has(topic) || !context || !payload || typeof payload !== 'object') {
    return res.status(400).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Invalid DSCT explanation topic or missing mathematical payload.',
        retryable: false,
      },
    });
  }

  const caseContext = context as CaseEvidenceContext;

  try {
    let result;
    let fallbackTag = '';
    try {
      result = await runDsctExplainer({
        topic,
        context: caseContext,
        payload,
        question: typeof question === 'string' ? question.slice(0, 500) : undefined,
      });
    } catch (aiCallErr: unknown) {
      const classified = classifyGeminiError(aiCallErr);
      if (classified.code !== 'RATE_LIMITED') throw aiCallErr;
      result = buildDeterministicDsctExplanation({
        topic,
        context: caseContext,
        payload,
        question: typeof question === 'string' ? question.slice(0, 500) : undefined,
      });
      fallbackTag = ' [deterministic-429-fallback]';
    }

    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: `AI_DSCT_EXPLAIN_${String(topic).toUpperCase()}`,
      target_type: 'dsct_module',
      target_id: String(topic),
      details: `Model=${result.model}${fallbackTag}; CitedIDs=${result.citedIds.slice(0, 8).join(',')}`,
    });

    return res.json({ status: 'success', result, audit });
  } catch (err: unknown) {
    const aiErr = classifyGeminiError(err);
    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: 'AI_REQUEST_FAILED',
      target_type: 'dsct_module',
      target_id: String(topic),
      details: `Topic=${topic}; ErrorCode=${aiErr.code}; Message=${aiErr.message.slice(0, 180)}`,
    });
    const httpStatus = aiErr.code === 'RATE_LIMITED' ? 429 : aiErr.code === 'MISSING_API_KEY' ? 503 : 502;
    return res.status(httpStatus).json({ status: 'error', error: aiErr, audit });
  }
});

// 4. RBAC-Enforced State-Changing Action: Commit Verified IOC Entity from Hybrid AI/Regex Analysis
app.post('/api/ai/commit-ioc', async (req: Request, res: Response) => {
  const { case_id, entity, source_note } = req.body || {};
  const actor = await enforceAuthorizedRole(req, res, ['admin', 'investigator'], {
    caseId: case_id || null,
    targetType: 'ai_commit_ioc',
    targetId: String(entity?.id || 'unknown_ioc'),
    actionDescription: 'commit AI-discovered IOCs to the case',
  });
  if (!actor) return;

  const allowedTypes = new Set(['person', 'device', 'file', 'account', 'event', 'ip']);
  if (
    !entity ||
    typeof entity.id !== 'string' ||
    !entity.id.trim() ||
    typeof entity.name !== 'string' ||
    !entity.name.trim() ||
    !allowedTypes.has(entity.type)
  ) {
    return res.status(400).json({
      status: 'error',
      message: 'Invalid IOC entity payload.',
    });
  }

  const sanitizedEntity = {
    id: entity.id.trim().slice(0, 80),
    name: entity.name.trim().slice(0, 140),
    type: entity.type,
    description: typeof entity.description === 'string' ? entity.description.slice(0, 400) : '',
    timestamp: typeof entity.timestamp === 'string' ? entity.timestamp : new Date().toISOString(),
  };

  const audit = await safeRecordAuditLog({
    case_id: case_id || null,
    actor,
    action: 'AI_COMMIT_VERIFIED_IOC',
    target_type: sanitizedEntity.type,
    target_id: sanitizedEntity.id,
    details: `${String(source_note || 'Committed deterministic Regex/Hybrid AI IOC entity').slice(0, 300)}`,
  });

  return res.json({ status: 'success', entity: sanitizedEntity, audit });
});

const ALLOWED_BUDDY_TABS = new Set([
  'graph',
  'database',
  'sql_db',
  'ai_assistant',
  'sets',
  'relations',
  'automata',
  'regex',
  'cfg',
  'pda',
]);

// 5. Context-Aware Character Buddy Companion (Read-Only Grounded Explainer across all Views & DSCT Units)
app.post('/api/ai/buddy', async (req: Request, res: Response) => {
  const actor = resolveRequestActor(req);
  const { context, workspaceContext, question, intent, history } = req.body || {};

  if (!context || typeof context !== 'object' || !workspaceContext || typeof workspaceContext !== 'object') {
    return res.status(400).json({
      status: 'error',
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Missing active case context or live workspace context for Character Buddy.',
        retryable: false,
      },
    });
  }

  const rawTab = String(workspaceContext.activeTab || 'graph');
  const safeTab = ALLOWED_BUDDY_TABS.has(rawTab) ? rawTab : 'graph';
  const safeIntent = (['explain_screen', 'ask_question', 'explain_rbac_audit'].includes(intent)
    ? intent
    : 'explain_screen') as 'explain_screen' | 'ask_question' | 'explain_rbac_audit';

  const caseContext = context as CaseEvidenceContext;
  const sanitizedWorkspace: BuddyWorkspacePayload = {
    ...workspaceContext,
    activeTab: safeTab,
    activeTabLabel: String(workspaceContext.activeTabLabel || safeTab).slice(0, 80),
    userRole: actor.role,
    userName: actor.name,
  };

  const sanitizedHistory = Array.isArray(history)
    ? history
        .slice(-4)
        .filter((h: any) => h && (h.role === 'user' || h.role === 'buddy') && typeof h.text === 'string')
        .map((h: any) => ({ role: h.role as 'user' | 'buddy', text: h.text.slice(0, 300) }))
    : [];

  try {
    let result;
    let fallbackTag = '';
    try {
      result = await runCharacterBuddyCompanion({
        context: caseContext,
        workspaceContext: sanitizedWorkspace,
        question: typeof question === 'string' ? question.slice(0, 700) : undefined,
        intent: safeIntent,
        history: sanitizedHistory,
      });
    } catch (aiCallErr: unknown) {
      const classified = classifyGeminiError(aiCallErr);
      if (classified.code !== 'RATE_LIMITED') throw aiCallErr;
      result = buildDeterministicBuddyResponse({
        context: caseContext,
        workspaceContext: sanitizedWorkspace,
        question: typeof question === 'string' ? question.slice(0, 700) : undefined,
        intent: safeIntent,
      });
      fallbackTag = ' [deterministic-429-fallback]';
    }

    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: `AI_BUDDY_${safeTab.toUpperCase()}`,
      target_type: 'character_buddy',
      target_id: safeTab,
      details: `Model=${result.model}${fallbackTag}; Intent=${safeIntent}; Mood=${result.buddyMood}; CitedIDs=${result.citedIds.slice(0, 8).join(',')}`,
    });

    return res.json({ status: 'success', result, audit });
  } catch (err: unknown) {
    const aiErr = classifyGeminiError(err);
    const audit = await safeRecordAuditLog({
      case_id: caseContext.caseId || null,
      actor,
      action: 'AI_BUDDY_FAILED',
      target_type: 'character_buddy',
      target_id: safeTab,
      details: `Tab=${safeTab}; ErrorCode=${aiErr.code}; Message=${aiErr.message.slice(0, 180)}`,
    });
    const httpStatus = aiErr.code === 'RATE_LIMITED' ? 429 : aiErr.code === 'MISSING_API_KEY' ? 503 : 502;
    return res.status(httpStatus).json({ status: 'error', error: aiErr, audit });
  }
});

// Generate and serve the Project Overview & Technical Guide PDF
app.get('/api/project-overview.pdf', (req: Request, res: Response) => {
  const py = spawn('python3', [path.join(__dirname, 'server', 'project_pdf.py')]);
  const chunks: Buffer[] = [];
  let stderr = '';

  py.stdout.on('data', (chunk: Buffer) => {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  });
  py.stderr.on('data', (d) => {
    stderr += d.toString();
  });
  py.on('error', () => {
    if (!res.headersSent) {
      res.status(500).json({ status: 'error', message: 'Failed to generate Project Overview PDF.' });
    }
  });
  py.on('close', (code) => {
    if (res.headersSent) return;
    if (code !== 0 || chunks.length === 0) {
      res.status(500).json({
        status: 'error',
        message: stderr.trim() || 'Failed to generate Project Overview PDF.',
      });
      return;
    }
    const pdfBuffer = Buffer.concat(chunks);
    const disposition = req.query.inline === '1' ? 'inline' : 'attachment';
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `${disposition}; filename="Digital_Evidence_Relationship_Analyzer_Overview.pdf"`
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', String(pdfBuffer.length));
    res.send(pdfBuffer);
  });
});

// Run Python unit test suite
app.get('/api/dsct/run-tests', async (_req: Request, res: Response) => {
  try {
    const py = spawn('python3', ['-m', 'unittest', 'test_dsct.py', '-v'], {
      cwd: path.join(__dirname, 'server'),
    });

    let output = '';
    py.stdout.on('data', (d) => { output += d.toString(); });
    py.stderr.on('data', (d) => { output += d.toString(); });

    py.on('close', (code) => {
      const lines = output.split('\n');
      const tests = [];
      let passedCount = 0;

      for (const line of lines) {
        if (line.includes('... ok')) {
          const testName = line.split('...')[0].trim();
          tests.push({ name: testName, status: 'PASSED' });
          passedCount++;
        } else if (line.includes('... FAIL') || line.includes('... ERROR')) {
          const testName = line.split('...')[0].trim();
          tests.push({ name: testName, status: 'FAILED' });
        }
      }

      res.json({
        status: code === 0 ? 'success' : 'failure',
        total_tests: tests.length,
        passed_tests: passedCount,
        all_passed: code === 0,
        tests,
        raw_output: output,
      });
    });
  } catch (err: any) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const httpServer = http.createServer(app);

  if (!isProd) {
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: !disableHmr,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(__dirname, 'dist', 'index.html'));
    });
  }

  httpServer.listen(PORT, () => {
    console.log(`Forensics DSCT Server running on port ${PORT}`);
  });
}

startServer();
