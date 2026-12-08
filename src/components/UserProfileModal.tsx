import React, { useState, useEffect } from 'react';
import { User, UserRole } from '../types';
import {
  changeUserPassword,
  getAuthProvider,
  getSessionExpiresAt,
  isSessionAuthenticated,
  validatePasswordStrength,
  fetchAdminUsers,
  updateUserRoleAdmin,
  resendVerificationEmail,
  verifyEmailToken,
  fetchEmailServiceStatus,
} from '../services/authService';
import {
  User as UserIcon,
  KeyRound,
  LogOut,
  CheckCircle2,
  AlertCircle,
  Clock,
  ShieldCheck,
  Users,
  MailCheck,
  MailWarning,
  Send,
} from 'lucide-react';

interface UserProfileModalProps {
  isOpen: boolean;
  user: User;
  caseCount: number;
  onClose: () => void;
  onLogout: () => void;
  onOpenAuth?: () => void;
}

export const UserProfileModal: React.FC<UserProfileModalProps> = ({
  isOpen,
  user,
  caseCount,
  onClose,
  onLogout,
  onOpenAuth,
}) => {
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [msg, setMsg] = useState<{ text: string; type: 'success' | 'error' } | null>(null);
  const [loading, setLoading] = useState(false);

  // Email verification state
  const [emailStatus, setEmailStatus] = useState<{ configured: boolean; provider: string } | null>(null);
  const [verifyTokenInput, setVerifyTokenInput] = useState('');
  const [verifyMsg, setVerifyMsg] = useState<{ text: string; type: 'success' | 'info' | 'error' } | null>(null);
  const [resendCooldown, setResendCooldown] = useState<number>(0);
  const [resendLoading, setResendLoading] = useState(false);
  const [verifyLoading, setVerifyLoading] = useState(false);

  // Admin RBAC directory state
  const [directoryUsers, setDirectoryUsers] = useState<User[]>([]);
  const [directoryLoading, setDirectoryLoading] = useState(false);
  const [roleUpdateMsg, setRoleUpdateMsg] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  const authProvider = getAuthProvider();
  const isAuthenticated = isSessionAuthenticated();
  const expiresAt = getSessionExpiresAt();
  const isSqliteAdmin = isAuthenticated && authProvider === 'sqlite' && user.role === 'admin';
  const isEmailVerified = Boolean(user.email_verified);

  useEffect(() => {
    if (!isOpen) {
      setOldPassword('');
      setNewPassword('');
      setMsg(null);
      setVerifyTokenInput('');
      setVerifyMsg(null);
      setRoleUpdateMsg(null);
      return;
    }
    let active = true;
    fetchEmailServiceStatus().then((st) => {
      if (active) setEmailStatus(st);
    });
    return () => {
      active = false;
    };
  }, [isOpen, user.id]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setResendCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendCooldown]);

  useEffect(() => {
    if (!isOpen || !isSqliteAdmin) return;
    let active = true;
    setDirectoryLoading(true);
    setRoleUpdateMsg(null);
    fetchAdminUsers().then((res) => {
      if (!active) return;
      if (res.users) {
        setDirectoryUsers(res.users);
      } else if (res.error) {
        setRoleUpdateMsg({ text: res.error, type: 'error' });
      }
      setDirectoryLoading(false);
    });
    return () => {
      active = false;
    };
  }, [isOpen, isSqliteAdmin]);

  if (!isOpen) return null;

  const newPwCheck = validatePasswordStrength(newPassword);

  const handleResendVerification = async () => {
    if (resendCooldown > 0 || resendLoading) return;
    setVerifyMsg(null);
    setResendLoading(true);
    try {
      const res = await resendVerificationEmail(user.email);
      if (res.rateLimited) {
        setResendCooldown(res.retryAfterSec || 60);
        setVerifyMsg({ text: res.message, type: 'error' });
      } else if (res.sent) {
        setResendCooldown(60);
        setVerifyMsg({ text: res.message, type: 'success' });
      } else if (res.deliveryStatus === 'unconfigured') {
        setVerifyMsg({ text: res.message, type: 'info' });
      } else {
        setVerifyMsg({ text: res.message, type: res.success ? 'info' : 'error' });
      }
    } finally {
      setResendLoading(false);
    }
  };

  const handleVerifyToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifyTokenInput.trim() || verifyLoading) return;
    setVerifyMsg(null);
    setVerifyLoading(true);
    try {
      const res = await verifyEmailToken(verifyTokenInput);
      if (res.success) {
        setVerifyTokenInput('');
        setVerifyMsg({ text: res.message, type: 'success' });
      } else {
        setVerifyMsg({ text: res.message, type: 'error' });
      }
    } finally {
      setVerifyLoading(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    if (!newPwCheck.isValid) {
      setMsg({ text: newPwCheck.firstError || 'New password does not meet policy requirements.', type: 'error' });
      return;
    }

    setLoading(true);
    try {
      const res = await changeUserPassword(oldPassword, newPassword);
      if (res.success) {
        setMsg({ text: res.message || 'Password successfully updated.', type: 'success' });
        setOldPassword('');
        setNewPassword('');
      } else {
        setMsg({ text: res.message || 'Failed to update password.', type: 'error' });
      }
    } finally {
      setLoading(false);
    }
  };

  const handleRoleChange = async (targetUserId: string, newRole: UserRole) => {
    setRoleUpdateMsg(null);
    const res = await updateUserRoleAdmin(targetUserId, newRole);
    if (res.error) {
      setRoleUpdateMsg({ text: res.error, type: 'error' });
      return;
    }
    if (res.user) {
      setDirectoryUsers((prev) => prev.map((u) => (u.id === targetUserId ? res.user! : u)));
      setRoleUpdateMsg({
        text: `Updated ${res.user.email} to ${res.user.role} (recorded in Audit Log).`,
        type: 'success',
      });
    }
  };

  const roleColors: Record<string, { bg: string; text: string; border: string }> = {
    admin: { bg: 'bg-indigo-950/80', text: 'text-indigo-400', border: 'border-indigo-700/60' },
    investigator: { bg: 'bg-sky-950/80', text: 'text-sky-400', border: 'border-sky-700/60' },
    viewer: { bg: 'bg-amber-950/80', text: 'text-amber-400', border: 'border-amber-700/60' },
  };

  const rStyle = roleColors[user.role] || roleColors.viewer;

  const sessionSummary =
    authProvider === 'sqlite' && expiresAt
      ? `In-memory session · Expires ${new Date(expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
      : authProvider === 'firebase'
      ? 'Google / Firebase Auth Session'
      : 'Unauthenticated Read-Only Guest Session';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 overflow-y-auto">
      <div className="bg-[#0D131F] border border-[#243247] rounded-2xl max-w-lg w-full shadow-2xl p-6 space-y-5 text-slate-100 max-h-[90vh] overflow-y-auto">
        {/* Header */}
        <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-[#121A29] border border-[#243247] flex items-center justify-center text-slate-200 shrink-0">
              <UserIcon className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="font-semibold text-white text-base truncate">{user.name}</h3>
                {isAuthenticated && (
                  <span
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono border ${
                      isEmailVerified
                        ? 'bg-emerald-950/70 border-emerald-700/60 text-emerald-300'
                        : 'bg-amber-950/70 border-amber-700/60 text-amber-300'
                    }`}
                  >
                    {isEmailVerified ? <MailCheck className="w-3 h-3" /> : <MailWarning className="w-3 h-3" />}
                    <span>{isEmailVerified ? 'Verified' : 'Unverified'}</span>
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400 font-mono truncate">{user.email}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white p-1 rounded-md"
            aria-label="Close profile modal"
          >
            ✕
          </button>
        </div>

        {/* Session Status Banner */}
        <div className="px-3 py-2 rounded-lg bg-[#080C14] border border-[#1C2636] flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
          <span className="flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-indigo-400" />
            <span>{sessionSummary}</span>
          </span>
          {!isAuthenticated && onOpenAuth && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenAuth();
              }}
              className="text-indigo-400 hover:text-indigo-300 font-sans font-semibold"
            >
              Sign In
            </button>
          )}
        </div>

        {/* Role & Case Badge */}
        <div className="grid grid-cols-2 gap-3 text-xs">
          <div className={`p-3 rounded-xl border ${rStyle.bg} ${rStyle.border} space-y-0.5`}>
            <span className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">Server-Verified Role</span>
            <div className={`font-bold capitalize text-sm ${rStyle.text}`}>{user.role}</div>
            <div className="text-[10px] text-slate-400">
              {user.role === 'admin'
                ? 'Full enterprise and user governance'
                : user.role === 'investigator'
                ? 'Evidence modification & analysis'
                : 'Read-only court auditor'}
            </div>
          </div>

          <div className="p-3 rounded-xl bg-[#080C14] border border-[#1C2636] space-y-0.5">
            <span className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">Active Cases</span>
            <div className="font-bold text-white text-sm tabular-nums">{caseCount} Case Files</div>
            <div className="text-[10px] text-slate-400">Stored in SQLite relation DB</div>
          </div>
        </div>

        {/* Email Verification Status & Controls (for authenticated SQLite accounts) */}
        {isAuthenticated && authProvider === 'sqlite' && (
          <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-white">
                {isEmailVerified ? (
                  <MailCheck className="w-4 h-4 text-emerald-400" />
                ) : (
                  <MailWarning className="w-4 h-4 text-amber-400" />
                )}
                <span>Email Address Verification</span>
              </div>
              <span
                className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                  isEmailVerified
                    ? 'bg-emerald-950/60 border-emerald-700/60 text-emerald-300'
                    : 'bg-amber-950/60 border-amber-700/60 text-amber-300'
                }`}
              >
                {isEmailVerified ? 'VERIFIED' : 'PENDING'}
              </span>
            </div>

            {isEmailVerified ? (
              <div className="text-[11px] text-slate-400 flex items-center justify-between gap-2">
                <span>
                  Verified for <span className="font-mono text-slate-200">{user.email}</span>
                </span>
                {user.email_verified_at && (
                  <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                    {new Date(user.email_verified_at).toLocaleDateString()}
                  </span>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Verify <span className="font-mono text-slate-200">{user.email}</span> using the single-use link sent to your inbox, or paste the verification token below.
                </p>

                {emailStatus && !emailStatus.configured && (
                  <div className="p-2.5 rounded-lg bg-[#0D131F] border border-[#243247] text-[11px] text-slate-300">
                    Outbound mail is not configured yet on the server. Set{' '}
                    <span className="font-mono text-indigo-300">RESEND_API_KEY</span>,{' '}
                    <span className="font-mono text-indigo-300">SENDGRID_API_KEY</span>, or{' '}
                    <span className="font-mono text-indigo-300">SMTP_HOST</span> +{' '}
                    <span className="font-mono text-indigo-300">EMAIL_FROM</span> in environment secrets.
                  </div>
                )}

                {verifyMsg && (
                  <div
                    className={`p-2.5 rounded-lg text-[11px] flex items-start gap-2 border ${
                      verifyMsg.type === 'success'
                        ? 'bg-emerald-950/60 border-emerald-800/70 text-emerald-300'
                        : verifyMsg.type === 'info'
                        ? 'bg-sky-950/60 border-sky-800/70 text-sky-200'
                        : 'bg-rose-950/60 border-rose-800/70 text-rose-300'
                    }`}
                  >
                    {verifyMsg.type === 'success' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    ) : (
                      <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                    )}
                    <span>{verifyMsg.text}</span>
                  </div>
                )}

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleResendVerification}
                    disabled={resendLoading || resendCooldown > 0}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-[#121A29] hover:bg-[#1B273D] disabled:opacity-50 text-slate-200 border border-[#243247] rounded-lg text-[11px] font-medium transition-colors"
                  >
                    <Send className="w-3.5 h-3.5 text-indigo-400" />
                    <span className="font-mono tabular-nums">
                      {resendLoading
                        ? 'Sending...'
                        : resendCooldown > 0
                        ? `Resend in ${resendCooldown}s`
                        : 'Resend verification email'}
                    </span>
                  </button>
                </div>

                <form onSubmit={handleVerifyToken} className="flex items-center gap-2">
                  <input
                    type="text"
                    value={verifyTokenInput}
                    onChange={(e) => setVerifyTokenInput(e.target.value)}
                    placeholder="Paste single-use verification token"
                    className="flex-1 bg-[#0D131F] border border-[#243247] rounded-lg px-2.5 py-1.5 text-[11px] text-slate-200 font-mono focus:outline-none focus:border-indigo-500"
                  />
                  <button
                    type="submit"
                    disabled={verifyLoading || !verifyTokenInput.trim()}
                    className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white rounded-lg text-[11px] font-semibold transition-colors"
                  >
                    {verifyLoading ? 'Verifying...' : 'Verify'}
                  </button>
                </form>
              </div>
            )}
          </div>
        )}

        {/* Change Password Form (only for authenticated SQLite terminal accounts) */}
        {isAuthenticated && authProvider === 'sqlite' && (
          <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <KeyRound className="w-4 h-4 text-indigo-400" />
              <span>Rotate Cryptographic Password</span>
            </div>

            {msg && (
              <div
                className={`p-2.5 rounded-lg text-xs flex items-center gap-2 ${
                  msg.type === 'success'
                    ? 'bg-emerald-950/70 border border-emerald-800 text-emerald-300'
                    : 'bg-rose-950/70 border border-rose-800 text-rose-300'
                }`}
              >
                {msg.type === 'success' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertCircle className="w-4 h-4 shrink-0" />}
                <span>{msg.text}</span>
              </div>
            )}

            <form onSubmit={handleChangePassword} className="space-y-2.5 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Current Password</label>
                <input
                  type="password"
                  value={oldPassword}
                  onChange={(e) => setOldPassword(e.target.value)}
                  required
                  className="w-full bg-[#0D131F] border border-[#243247] rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">New Password</label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  minLength={8}
                  maxLength={128}
                  className="w-full bg-[#0D131F] border border-[#243247] rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-indigo-500 font-mono"
                />
                {newPassword && (
                  <div className="mt-2 space-y-1">
                    <div className="h-1 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div className={`h-full ${newPwCheck.color} transition-all`} style={{ width: `${newPwCheck.score}%` }} />
                    </div>
                    <div className="grid grid-cols-1 gap-0.5 text-[10px]">
                      {newPwCheck.rules.map((r) => (
                        <div key={r.id} className={r.met ? 'text-emerald-400' : 'text-slate-500'}>
                          {r.met ? '✓' : '○'} {r.label}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <button
                type="submit"
                disabled={loading || !newPwCheck.isValid}
                className="w-full py-1.5 bg-[#162033] hover:bg-[#1E2C45] disabled:opacity-50 text-slate-200 font-medium rounded-lg transition-colors border border-[#243247]"
              >
                {loading ? 'Updating Credentials...' : 'Update Password Hash'}
              </button>
            </form>
          </div>
        )}

        {/* Admin-Only RBAC Governance Directory */}
        {isSqliteAdmin && (
          <div className="p-4 bg-[#080C14] rounded-xl border border-[#1C2636] space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <Users className="w-4 h-4 text-indigo-400" />
                <span>Admin RBAC Role Management</span>
              </div>
              <span className="text-[10px] font-mono text-indigo-400 flex items-center gap-1">
                <ShieldCheck className="w-3 h-3" /> Server-Enforced
              </span>
            </div>

            {roleUpdateMsg && (
              <div
                className={`p-2 rounded-lg text-[11px] ${
                  roleUpdateMsg.type === 'success'
                    ? 'bg-emerald-950/60 border border-emerald-800/70 text-emerald-300'
                    : 'bg-rose-950/60 border border-rose-800/70 text-rose-300'
                }`}
              >
                {roleUpdateMsg.text}
              </div>
            )}

            {directoryLoading ? (
              <div className="text-[11px] text-slate-500 font-mono">Loading accounts from SQLite...</div>
            ) : (
              <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                {directoryUsers.map((acct) => (
                  <div
                    key={acct.id}
                    className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-[#0D131F] border border-[#1C2636] text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-slate-200 font-medium truncate">{acct.name}</span>
                        <span
                          className={`text-[9px] font-mono px-1.5 py-0.2 rounded border shrink-0 ${
                            acct.email_verified
                              ? 'bg-emerald-950/60 border-emerald-800/60 text-emerald-300'
                              : 'bg-amber-950/60 border-amber-800/60 text-amber-300'
                          }`}
                        >
                          {acct.email_verified ? 'verified' : 'unverified'}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono truncate">{acct.email}</div>
                    </div>
                    <select
                      value={acct.role}
                      onChange={(e) => handleRoleChange(acct.id, e.target.value as UserRole)}
                      className="bg-[#080C14] border border-[#243247] rounded-md px-2 py-1 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-indigo-500"
                      aria-label={`Change role for ${acct.email}`}
                    >
                      <option value="viewer">viewer</option>
                      <option value="investigator">investigator</option>
                      <option value="admin">admin</option>
                    </select>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Footer Actions */}
        <div className="pt-2 border-t border-[#1C2636] flex items-center justify-between gap-2">
          {onOpenAuth && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenAuth();
              }}
              className="px-3.5 py-2 bg-[#121A29] hover:bg-[#1B273D] text-slate-200 border border-[#243247] rounded-lg text-xs font-medium transition-colors"
            >
              Switch Account
            </button>
          )}
          {isAuthenticated ? (
            <button
              type="button"
              onClick={() => {
                onLogout();
                onClose();
              }}
              className="flex items-center gap-1.5 px-4 py-2 bg-rose-950/60 hover:bg-rose-900 text-rose-300 border border-rose-800/80 rounded-lg text-xs font-semibold transition-colors ml-auto"
            >
              <LogOut className="w-4 h-4" />
              <span>Sign Out of Terminal</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 bg-[#162033] hover:bg-[#1E2C45] text-slate-200 rounded-lg text-xs font-medium ml-auto"
            >
              Close
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
