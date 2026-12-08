import React, { useState, useEffect } from 'react';
import { User } from '../types';
import {
  loginUser,
  registerUser,
  normalizeEmail,
  validatePasswordStrength,
  resendVerificationEmail,
  verifyEmailToken,
  VerificationEmailDeliveryInfo,
} from '../services/authService';
import { isFirebaseReady, signInWithGoogleFirebase } from '../services/firestoreService';
import {
  Shield,
  Lock,
  Mail,
  MailCheck,
  User as UserIcon,
  Eye,
  EyeOff,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  ShieldCheck,
  UserCheck,
  Clock,
  Info,
  Chrome,
  Send,
  ArrowRight,
} from 'lucide-react';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (user: User) => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({ isOpen, onClose, onSuccess }) => {
  const [mode, setMode] = useState<'login' | 'register' | 'verify'>('login');

  // Form fields
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');

  const [showPassword, setShowPassword] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isConflict, setIsConflict] = useState(false);
  const [lockoutSeconds, setLockoutSeconds] = useState<number>(0);
  const [loading, setLoading] = useState(false);

  // Email verification state
  const [registeredUser, setRegisteredUser] = useState<User | null>(null);
  const [verificationDelivery, setVerificationDelivery] = useState<VerificationEmailDeliveryInfo | null>(null);
  const [verificationTokenInput, setVerificationTokenInput] = useState('');
  const [verifyFeedback, setVerifyFeedback] = useState<{ type: 'success' | 'info' | 'error'; text: string } | null>(null);
  const [resendCooldown, setResendCooldown] = useState<number>(0);
  const [resendLoading, setResendLoading] = useState(false);
  const [verifyLoading, setVerifyLoading] = useState(false);

  useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const timer = window.setInterval(() => {
      setLockoutSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [lockoutSeconds]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setResendCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendCooldown]);

  useEffect(() => {
    if (!isOpen) {
      setMode('login');
      setPassword('');
      setErrorMsg(null);
      setIsConflict(false);
      setRegisteredUser(null);
      setVerificationDelivery(null);
      setVerificationTokenInput('');
      setVerifyFeedback(null);
      setShowPassword(false);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const strength = validatePasswordStrength(password);
  const normalizedPreview = normalizeEmail(email);
  const firebaseEnabled = isFirebaseReady();

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockoutSeconds > 0) return;
    setErrorMsg(null);
    setIsConflict(false);
    setLoading(true);

    try {
      const cleanEmail = normalizeEmail(email);
      setEmail(cleanEmail);
      const res = await loginUser(cleanEmail, password);
      if (res.rateLimited) {
        const secs = res.retryAfterSec || 60;
        setLockoutSeconds(secs);
        setErrorMsg(res.error || `Too many failed sign-in attempts. Wait ${secs} seconds.`);
      } else if (res.error) {
        setErrorMsg(res.error);
      } else if (res.user) {
        setPassword('');
        setLockoutSeconds(0);
        onSuccess(res.user);
        onClose();
      }
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setIsConflict(false);

    if (name.trim().length < 2) {
      setErrorMsg('Full name must be at least 2 characters.');
      return;
    }

    if (!strength.isValid) {
      setErrorMsg(strength.firstError || 'Password does not meet all security requirements.');
      return;
    }

    setLoading(true);
    try {
      const cleanEmail = normalizeEmail(email);
      setEmail(cleanEmail);
      const res = await registerUser(name.trim(), cleanEmail, password);
      if (res.error) {
        setErrorMsg(res.error);
        setIsConflict(Boolean(res.conflict));
      } else if (res.user) {
        setPassword('');
        onSuccess(res.user);
        if (!res.user.email_verified) {
          setRegisteredUser(res.user);
          setVerificationDelivery(res.verificationEmail || null);
          setVerifyFeedback(
            res.verificationEmail?.sent
              ? {
                  type: 'success',
                  text: res.verificationEmail.message || `Verification email sent to ${res.user.email}.`,
                }
              : {
                  type: 'info',
                  text:
                    res.verificationEmail?.message ||
                    'Account created. Configure RESEND_API_KEY, SENDGRID_API_KEY, or SMTP_* in server Secrets to send live verification emails.',
                }
          );
          setMode('verify');
        } else {
          onClose();
        }
      }
    } finally {
      setLoading(false);
    }
  };

  const handleResendVerification = async () => {
    if (resendCooldown > 0 || resendLoading) return;
    setVerifyFeedback(null);
    setResendLoading(true);
    try {
      const targetEmail = registeredUser?.email || normalizeEmail(email);
      const res = await resendVerificationEmail(targetEmail || undefined);
      if (res.rateLimited) {
        const secs = res.retryAfterSec || 60;
        setResendCooldown(secs);
        setVerifyFeedback({ type: 'error', text: res.message });
      } else if (res.sent) {
        setResendCooldown(60);
        setVerifyFeedback({ type: 'success', text: res.message });
      } else if (res.deliveryStatus === 'unconfigured') {
        setVerifyFeedback({ type: 'info', text: res.message });
      } else if (res.success) {
        setVerifyFeedback({ type: 'info', text: res.message });
      } else {
        setVerifyFeedback({ type: 'error', text: res.message });
      }
    } finally {
      setResendLoading(false);
    }
  };

  const handleVerifyTokenSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verificationTokenInput.trim() || verifyLoading) return;
    setVerifyFeedback(null);
    setVerifyLoading(true);
    try {
      const res = await verifyEmailToken(verificationTokenInput);
      if (res.success) {
        setVerificationTokenInput('');
        if (res.user) {
          setRegisteredUser(res.user);
          onSuccess(res.user);
        }
        setVerifyFeedback({ type: 'success', text: res.message });
      } else {
        setVerifyFeedback({ type: 'error', text: res.message });
      }
    } finally {
      setVerifyLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setErrorMsg(null);
    setIsConflict(false);
    setLoading(true);
    try {
      const res = await signInWithGoogleFirebase();
      if (res.error) {
        setErrorMsg(res.error);
      } else if (res.user) {
        onSuccess(res.user);
        onClose();
      }
    } finally {
      setLoading(false);
    }
  };

  // Quick 1-Click demo accounts for seamless presentation
  const handleQuickDemoLogin = async (demoEmail: string, demoPw: string) => {
    setEmail(demoEmail);
    setPassword(demoPw);
    setErrorMsg(null);
    setIsConflict(false);
    setLoading(true);
    try {
      const res = await loginUser(demoEmail, demoPw);
      if (res.rateLimited) {
        const secs = res.retryAfterSec || 60;
        setLockoutSeconds(secs);
        setErrorMsg(res.error || `Too many attempts. Wait ${secs} seconds.`);
      } else if (res.user) {
        setPassword('');
        setLockoutSeconds(0);
        onSuccess(res.user);
        onClose();
      } else if (res.error) {
        setErrorMsg(res.error);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 overflow-y-auto">
      <div className="bg-[#0D131F] border border-[#243247] rounded-2xl max-w-md w-full shadow-2xl overflow-hidden space-y-4 p-6 text-slate-100">
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-950/90 border border-indigo-700/60 flex items-center justify-center text-indigo-400">
              {mode === 'verify' ? <MailCheck className="w-4 h-4" /> : <Shield className="w-4 h-4" />}
            </div>
            <div>
              <h3 className="font-semibold text-white text-base">
                {mode === 'login'
                  ? 'Forensic Analyst Sign In'
                  : mode === 'register'
                  ? 'Create Analyst Account'
                  : 'Verify Email Address'}
              </h3>
              <p className="text-[11px] text-slate-400">
                In-Memory Session · Authoritative Server RBAC
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded-md"
            aria-label="Close authentication modal"
          >
            ✕
          </button>
        </div>

        {/* Mode Switcher */}
        <div className="flex bg-[#080C14] p-1 rounded-lg border border-[#1C2636] text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setErrorMsg(null);
              setIsConflict(false);
            }}
            className={`flex-1 py-1.5 rounded-md transition-colors ${
              mode === 'login' ? 'bg-indigo-600 text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Log In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('register');
              setErrorMsg(null);
              setIsConflict(false);
            }}
            className={`flex-1 py-1.5 rounded-md transition-colors ${
              mode === 'register' ? 'bg-indigo-600 text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Register
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('verify');
              setErrorMsg(null);
              setIsConflict(false);
            }}
            className={`flex-1 py-1.5 rounded-md transition-colors ${
              mode === 'verify' ? 'bg-indigo-600 text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Verify Email
          </button>
        </div>

        {/* Rate-limit countdown banner */}
        {lockoutSeconds > 0 && mode !== 'verify' && (
          <div className="p-3 bg-amber-950/60 border border-amber-700/70 rounded-lg text-xs text-amber-200 flex items-center gap-2.5">
            <Clock className="w-4 h-4 text-amber-400 shrink-0" />
            <div className="flex-1">
              <div className="font-semibold text-amber-100">Login Throttled (HTTP 429)</div>
              <div className="text-[11px] text-amber-300 font-mono tabular-nums">
                Retry unlocked in {lockoutSeconds}s
              </div>
            </div>
          </div>
        )}

        {/* Error banner */}
        {errorMsg && lockoutSeconds === 0 && mode !== 'verify' && (
          <div className="p-3 bg-rose-950/70 border border-rose-800/80 rounded-lg text-xs text-rose-200 space-y-1.5">
            <div className="flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
            {isConflict && mode === 'register' && (
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setErrorMsg(null);
                  setIsConflict(false);
                }}
                className="text-[11px] font-semibold text-indigo-300 hover:text-indigo-200 underline pl-6"
              >
                Switch to Log In with {normalizedPreview}
              </button>
            )}
          </div>
        )}

        {/* Login Form */}
        {mode === 'login' && (
          <form onSubmit={handleLoginSubmit} className="space-y-3.5 text-xs">
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Email Address</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onBlur={() => setEmail((v) => normalizeEmail(v))}
                  placeholder="analyst@forensics.local"
                  autoComplete="email"
                  required
                  className="w-full bg-[#080C14] border border-[#243247] rounded-lg pl-9 pr-3 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono text-xs"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-300 mb-1 font-medium">Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  autoComplete="current-password"
                  required
                  className="w-full bg-[#080C14] border border-[#243247] rounded-lg pl-9 pr-10 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono text-xs"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading || lockoutSeconds > 0}
              className="w-full py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold rounded-lg shadow transition-colors flex items-center justify-center gap-1.5"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>
                {loading
                  ? 'Authenticating...'
                  : lockoutSeconds > 0
                  ? `Locked (${lockoutSeconds}s)`
                  : 'Sign In to Investigation Cockpit'}
              </span>
            </button>
          </form>
        )}

        {/* Register Form */}
        {mode === 'register' && (
          <form onSubmit={handleRegisterSubmit} className="space-y-3.5 text-xs">
            <div>
              <label className="block text-slate-300 mb-1 font-medium">Full Name</label>
              <div className="relative">
                <UserIcon className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Det. Morgan Reed"
                  required
                  minLength={2}
                  maxLength={100}
                  className="w-full bg-[#080C14] border border-[#243247] rounded-lg pl-9 pr-3 py-2 text-slate-200 focus:outline-none focus:border-indigo-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-slate-300 mb-1 font-medium">Work Email</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onBlur={() => setEmail((v) => normalizeEmail(v))}
                  placeholder="m.reed@cyberforensics.gov"
                  autoComplete="email"
                  required
                  className="w-full bg-[#080C14] border border-[#243247] rounded-lg pl-9 pr-3 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono"
                />
              </div>
              {email && email !== normalizedPreview && (
                <p className="text-[10px] text-slate-400 mt-1 font-mono">
                  Normalized to: <span className="text-slate-200">{normalizedPreview}</span>
                </p>
              )}
            </div>

            <div>
              <label className="block text-slate-300 mb-1 font-medium">Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  autoComplete="new-password"
                  required
                  minLength={8}
                  maxLength={128}
                  className="w-full bg-[#080C14] border border-[#243247] rounded-lg pl-9 pr-10 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>

              {/* Password Strength Meter & Server-Aligned Policy Checklist */}
              <div className="mt-2 space-y-1.5">
                <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${strength.color} transition-all duration-300`}
                    style={{ width: `${strength.score}%` }}
                  />
                </div>
                <div className="flex justify-between text-[10px] text-slate-400 font-mono">
                  <span>
                    Strength: <strong className="text-slate-200">{strength.label}</strong>
                  </span>
                  <span>PBKDF2-HMAC-SHA256</span>
                </div>
                <div className="grid grid-cols-1 gap-1 pt-1">
                  {strength.rules.map((rule) => (
                    <div
                      key={rule.id}
                      className={`flex items-center gap-1.5 text-[11px] ${
                        rule.met ? 'text-emerald-400' : 'text-slate-400'
                      }`}
                    >
                      <CheckCircle2
                        className={`w-3 h-3 shrink-0 ${rule.met ? 'text-emerald-400' : 'text-slate-600'}`}
                      />
                      <span>{rule.label}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Least-Privilege Role Notice */}
            <div className="p-2.5 rounded-lg bg-[#080C14] border border-[#1C2636] flex items-start gap-2 text-[11px] text-slate-400">
              <Info className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
              <span>
                New accounts start with read-only <strong className="text-amber-300">Viewer</strong> access. An Administrator can promote verified analysts to Investigator or Admin.
              </span>
            </div>

            <button
              type="submit"
              disabled={loading || !strength.isValid}
              className="w-full py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold rounded-lg shadow transition-colors flex items-center justify-center gap-1.5"
            >
              <UserCheck className="w-3.5 h-3.5" />
              <span>{loading ? 'Creating Account...' : 'Register & Sign In'}</span>
            </button>
          </form>
        )}

        {/* Verify Email Form & Status */}
        {mode === 'verify' && (
          <div className="space-y-3.5 text-xs">
            <div className="p-3 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-white">Email Verification Status</span>
                <span
                  className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                    registeredUser?.email_verified
                      ? 'bg-emerald-950/60 border-emerald-700/60 text-emerald-300'
                      : 'bg-amber-950/60 border-amber-700/60 text-amber-300'
                  }`}
                >
                  {registeredUser?.email_verified ? 'VERIFIED' : 'PENDING'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {registeredUser
                  ? registeredUser.email_verified
                    ? `${registeredUser.email} is verified and ready for full forensic workflows.`
                    : `We issued a single-use verification link (30 min expiry) for ${registeredUser.email}. Open the email link or paste your token below.`
                  : 'Enter your account email to resend a verification link, or paste the single-use verification token you received.'}
              </p>
              {verificationDelivery && verificationDelivery.deliveryStatus === 'unconfigured' && !registeredUser?.email_verified && (
                <div className="text-[10px] font-mono text-slate-400 pt-1 border-t border-[#1C2636]">
                  Mail provider not configured on server (set RESEND_API_KEY, SENDGRID_API_KEY, or SMTP_HOST + EMAIL_FROM in Secrets).
                </div>
              )}
            </div>

            {verifyFeedback && (
              <div
                className={`p-3 rounded-lg text-xs flex items-start gap-2 border ${
                  verifyFeedback.type === 'success'
                    ? 'bg-emerald-950/60 border-emerald-800/80 text-emerald-200'
                    : verifyFeedback.type === 'info'
                    ? 'bg-sky-950/50 border-sky-800/70 text-sky-200'
                    : 'bg-rose-950/70 border-rose-800/80 text-rose-200'
                }`}
              >
                {verifyFeedback.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                )}
                <span>{verifyFeedback.text}</span>
              </div>
            )}

            {!registeredUser?.email_verified && (
              <>
                <div>
                  <label className="block text-slate-300 mb-1 font-medium">Account Email</label>
                  <div className="flex gap-2">
                    <input
                      type="email"
                      value={registeredUser?.email || email}
                      onChange={(e) => {
                        if (registeredUser) setRegisteredUser(null);
                        setEmail(e.target.value);
                      }}
                      onBlur={() => setEmail((v) => normalizeEmail(v))}
                      placeholder="analyst@forensics.local"
                      className="flex-1 bg-[#080C14] border border-[#243247] rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={handleResendVerification}
                      disabled={resendLoading || resendCooldown > 0 || !(registeredUser?.email || email.trim())}
                      className="px-3 py-2 bg-[#121A29] hover:bg-[#1B273D] disabled:opacity-50 text-slate-200 border border-[#243247] rounded-lg font-medium flex items-center gap-1.5 shrink-0 transition-colors"
                    >
                      <Send className="w-3.5 h-3.5 text-indigo-400" />
                      <span className="font-mono tabular-nums text-[11px]">
                        {resendLoading ? 'Sending...' : resendCooldown > 0 ? `${resendCooldown}s` : 'Resend'}
                      </span>
                    </button>
                  </div>
                </div>

                <form onSubmit={handleVerifyTokenSubmit} className="space-y-2">
                  <label className="block text-slate-300 font-medium">Single-Use Verification Token</label>
                  <input
                    type="text"
                    value={verificationTokenInput}
                    onChange={(e) => setVerificationTokenInput(e.target.value)}
                    placeholder="Paste verification token from your email"
                    className="w-full bg-[#080C14] border border-[#243247] rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono text-xs"
                  />
                  <button
                    type="submit"
                    disabled={verifyLoading || !verificationTokenInput.trim()}
                    className="w-full py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold rounded-lg shadow transition-colors flex items-center justify-center gap-1.5"
                  >
                    <MailCheck className="w-3.5 h-3.5" />
                    <span>{verifyLoading ? 'Verifying Token...' : 'Verify Email Token'}</span>
                  </button>
                </form>
              </>
            )}

            {registeredUser && (
              <button
                type="button"
                onClick={onClose}
                className="w-full py-2 bg-[#121A29] hover:bg-[#1B273D] text-slate-100 border border-[#243247] font-semibold rounded-lg transition-colors flex items-center justify-center gap-1.5"
              >
                <span>Continue to Workspace</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        )}

        {/* Google / Firebase Auth Option */}
        {firebaseEnabled && (
          <div className="pt-2 border-t border-[#1C2636]">
            <button
              type="button"
              onClick={handleGoogleSignIn}
              disabled={loading}
              className="w-full py-2 px-3 bg-[#080C14] hover:bg-[#141E30] border border-[#243247] rounded-lg text-xs font-medium text-slate-200 flex items-center justify-center gap-2 transition-colors"
            >
              <Chrome className="w-3.5 h-3.5 text-sky-400" />
              <span>Continue with Google (Firebase Auth)</span>
            </button>
          </div>
        )}

        {/* 1-Click Demo Profiles for Seamless Presentation */}
        <div className="pt-3 border-t border-[#1C2636] space-y-2">
          <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider block">
            1-Click Presentation Demo Logins:
          </span>
          <div className="grid grid-cols-3 gap-1.5 text-[11px]">
            <button
              type="button"
              disabled={loading}
              onClick={() => handleQuickDemoLogin('admin@forensics.local', 'Admin@1234')}
              className="p-2 rounded-lg bg-[#080C14] hover:bg-[#141E30] border border-[#1C2636] text-left transition-colors"
            >
              <div className="font-bold text-indigo-400 flex items-center gap-1">
                <ShieldCheck className="w-3 h-3" /> Admin
              </div>
              <div className="text-[10px] text-slate-500">Dr. Sarah Chen</div>
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={() => handleQuickDemoLogin('investigator@forensics.local', 'Investigate@1234')}
              className="p-2 rounded-lg bg-[#080C14] hover:bg-[#141E30] border border-[#1C2636] text-left transition-colors"
            >
              <div className="font-bold text-sky-400 flex items-center gap-1">
                <Shield className="w-3 h-3" /> Investigator
              </div>
              <div className="text-[10px] text-slate-500">Det. Vance</div>
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={() => handleQuickDemoLogin('viewer@forensics.local', 'Viewer@1234')}
              className="p-2 rounded-lg bg-[#080C14] hover:bg-[#141E30] border border-[#1C2636] text-left transition-colors"
            >
              <div className="font-bold text-amber-400 flex items-center gap-1">
                <UserIcon className="w-3 h-3" /> Viewer
              </div>
              <div className="text-[10px] text-slate-500">James Wilson</div>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
