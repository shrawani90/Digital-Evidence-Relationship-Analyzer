# Security Summary

**Reviewed Files**: 16
**Issues Resolved**: 14

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Self-Assigned Privileged Roles | `server.ts`, `server/db.py`, `src/components/AuthModal.tsx` | `server.ts:533`, `server/db.py:285` | New accounts could pick `admin` or `investigator` during self-registration and immediately receive write or administrative permissions. | High | Fixed | Self-registration strictly assigns the read-only `viewer` role; attempts to supply an elevated role return HTTP `403` and log `ACCESS_DENIED_403`. Role promotions are restricted to an Admin-only route backed by SQLite. |
| Client-Spoofable Role Headers | `server.ts`, `src/services/aiClient.ts`, `src/App.tsx` | `server.ts:460` | Unauthenticated callers could pass `X-Actor-Role: admin` or `X-Actor-Name` headers and bypass server-side Viewer write restrictions on `/api/db/sync` and `/api/ai/commit-ioc`. | High | Fixed | Removed all trust in `X-Actor-*` headers. Every protected route resolves user identity and role authoritatively from a server-verified session looked up against SQLite (`users` table); unauthenticated callers always resolve to read-only `Guest Viewer`. |
| Browser Storage Auth Tokens & Stale Sessions | `src/services/authService.ts`, `server.ts`, `src/App.tsx` | `src/services/authService.ts:15`, `server.ts:141` | Session tokens were previously persisted in `localStorage`, and reloading without a token dropped active sessions or defaulted to a spoofed profile. | High | Fixed | Kept tokens out of `localStorage`/`sessionStorage` (in-memory Bearer + server-issued `HttpOnly` `dera_session` cookie with `Secure; SameSite=None; Partitioned` on HTTPS previews and `SameSite=Lax` on local HTTP). Added non-401 `GET /api/auth/session` restoration, proactive expiry timers, and CSRF checks (`X-Requested-With` / same-host `Origin`) returning `HTTP 403` (`CSRF_BLOCKED`) on cross-site cookie mutations. |
| Unrevoked Tokens on Password Change & Role Switch | `server.ts`, `src/services/authService.ts`, `src/App.tsx` | `server.ts:221`, `server.ts:785` | Changing a password did not invalidate previously issued tokens, and switching from Admin to Viewer left the previous Admin token active until its 2-hour TTL expired; switching from Firebase to a SQLite demo role left the Firebase session active. | High | Fixed | Added per-user `userTokenRevokedBefore` invalidation + rotated session token/cookie issuance on `POST /api/auth/change-password`, immediate incoming-token revocation on `POST /api/auth/login` and `POST /api/auth/register`, and Firebase sign-out when switching to SQLite demo roles. |
| Spoofable Proxy IP & Verification Link Host Header | `server.ts` | `server.ts:62`, `server.ts:328` | Missing `trust proxy` caused `getClientIp` to trust the leftmost client-controlled `X-Forwarded-For` value for rate limiting, and `resolveAppBaseUrl` constructed verification links from an unvalidated `Host`/`X-Forwarded-Host` header. | Medium | Fixed | Enabled `app.set('trust proxy', 1)`, switched `getClientIp` to proxy-aware `req.ip`, and validated hostnames against a strict allowlist regex in `resolveAppBaseUrl`. |
| Verification Enumeration & Unthrottled Token Verification | `server.ts` | `server.ts:816`, `server.ts:954` | Unauthenticated `POST /api/auth/resend-verification` leaked whether an email existed or was unverified via status differences, ignored expired Bearer tokens, and `POST /api/auth/verify-email` had no IP rate limit. | Medium | Fixed | Returned a uniform `HTTP 200` message for all unauthenticated resend requests, returned `HTTP 401` when an expired/invalid Bearer token is supplied, enforced per-email 60s cooldown + dual-key 15-min burst limits (`HTTP 429` + `EMAIL_VERIFICATION_RATE_LIMITED_429` audit log), and added a 15-attempts/10-min IP limit on `POST /api/auth/verify-email`. |
| Login IP Lockout Threshold & Stale Failure Decay | `server.ts` | `server.ts:604`, `server.ts:675` | Login IP throttling missed returning `HTTP 429` on the exact threshold attempt and never decayed old failed login counts after inactivity. | Medium | Fixed | Checked both `emailLockedUntil` and `ipLockedUntil` on threshold attempts (returning `HTTP 429` with `Retry-After: 60` and `LOGIN_RATE_LIMITED` audit log) and added a 10-minute sliding decay window for non-locked failures. |
| Unauthenticated & Forgeable Audit Entries | `server.ts` | `server.ts:1165` | Any unauthenticated caller could post arbitrary audit entries, and newly added system actions (`CREATE_CASE`, `CLONE_CASE`, `DELETE_CASE`, `EMAIL_RATE_LIMITED_429`, `EMAIL_VERIFICATION_RATE_LIMITED_429`, `AI_COMMIT_VERIFIED_IOC`) were not reserved. | Medium | Fixed | Required an authenticated session on `POST /api/audit-logs`, bound actor identity from SQLite, and expanded `RESERVED_AUDIT_ACTIONS` so clients cannot forge server-recorded security or case-mutation events (`HTTP 403`). |
| Client-Side Role Short-Circuit & Stale Modal State | `src/App.tsx`, `src/components/AuthModal.tsx`, `src/components/UserProfileModal.tsx` | `src/App.tsx:266`, `src/components/AuthModal.tsx:31` | Viewer case creation stopped client-side instead of exercising server `HTTP 403` + audit logging, and Auth/Profile modals retained previous password inputs, banners, or role feedback across session switches. | Low | Fixed | Routed non-Firebase Viewer case creation through `POST /api/db/cases` so the server enforces `HTTP 403` and logs `ACCESS_DENIED_403`, triggered background session resync on `HTTP 403`, and reset modal state cleanly on close or user change. |
| Weak Password Policy & Email Duplicate Edge Cases | `server/db.py`, `server.ts`, `src/components/AuthModal.tsx` | `server/db.py:52` | Server registration previously lacked full complexity checks and case-insensitive conflict codes aligned with the UI meter. | Medium | Fixed | Synchronized the 5-rule password policy (8–128 chars, upper, lower, number, special) across `server/db.py` and the UI, normalized emails (`trim` + `lowercase`), returned `HTTP 409` on duplicates, and ran constant-time dummy verification on unknown emails. |
| Firestore Default-Allow Role Inversion & Self-Escalation | `firestore.rules`, `src/services/firestoreService.ts` | `firestore.rules:45`, `firestore.rules:165` | Negative role checks (`!isViewerRole()`) or self-assigned elevated roles could allow unauthorized case writes or cross-user PII reads. | High | Fixed | Replaced negative role checks with explicit positive `isAdmin()` / `isInvestigator()` gates, restricted non-admin profile creation to `role == 'viewer'`, isolated private contact info under `/users/{userId}/private/{docId}`, and verified 0 errors with `npx eslint firestore.rules`. |
| Transitive Firebase gRPC Dependency Advisory | `package.json`, `bun.lock` | `package.json:20` | `bun audit` reported an upstream transitive advisory in `@grpc/grpc-js@1.9.16` pulled in by `firebase@^13.4.0`. | Low | Needs Follow-Up | Browser code uses the modular Firebase Web SDK (not Node gRPC), so this transitive Node dependency is not reachable in the browser bundle. Update `firebase` when a newer SDK release bumps `@grpc/grpc-js >= 1.13.6`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server.ts`, `server/geminiService.ts`, `server/emailService.ts` | Gemini API keys, transactional email/SMTP credentials, and session signing secrets stay strictly on the server via `process.env` and are never exposed to the browser. |
| Password & Token Storage | `server/db.py` | Passwords use PBKDF2-HMAC-SHA256 (100,000 iterations) with unique per-user salts and constant-time comparison; single-use email verification tokens store only SHA-256 hashes with expiry and replay rejection. |
| Session Cookies & CSRF | `server.ts`, `src/services/authService.ts` | Sessions use signed `HttpOnly` cookies (`Secure; SameSite=None; Partitioned` on HTTPS previews, `SameSite=Lax` on local HTTP) paired with `X-Requested-With` / same-host `Origin` CSRF validation on cookie mutations. |
| Database Queries & Schema Integrity | `server/db.py` | All SQLite queries use parameterized `?` placeholders, foreign keys (`PRAGMA foreign_keys = ON`), entity/relation allowlists, last-Admin demotion protection, and last-Case deletion protection. |
| Server-Side RBAC & Audit Trail | `server.ts` | Every write, sync, case mutation, IOC commit, report email, and admin directory/role route enforces authoritative database roles via `enforceAuthorizedRole`, returning `HTTP 403` and recording `ACCESS_DENIED_403` in SQLite. |
| Automated Test Coverage | `server/test_dsct.py`, `server/test_auth_security.py` | All 22 DSCT formal-methods unit tests and 8 isolated SQLite auth/RBAC/email-verification/case-protection unit tests pass cleanly without touching live data. |
| Firestore Security Rules | `firestore.rules`, `firebase-blueprint.json`, `security_spec.md` | Enforces default-deny catch-all, verified email checks, positive `isAdmin()`/`isInvestigator()` write gates, split-collection PII isolation, and append-only audit logs (`npx eslint firestore.rules` passed with 0 errors). |

---

## PoC Verification

### 1. Cookie Flags, Session Restore & Cookie-Only CSRF Protection
#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-Context Session Cookies & Missing Cookie CSRF Guard |
| Impact | High |
| Affected File | `server.ts:141`, `server.ts:406`, `server.ts:693` |
| Test Scenario | `POST /api/auth/login` over local HTTP and proxied `X-Forwarded-Proto: https`; cookie-only `GET /api/auth/session`; cookie-only `POST /api/db/cases` without `Origin`/`X-Requested-With` and with cross-site `Origin: https://evil.example` |

#### How It Was Fixed
Issued `HttpOnly` `dera_session` cookies with environment-aware attributes (`SameSite=Lax` locally; `Secure; SameSite=None; Partitioned` under HTTPS proxies), added `GET /api/auth/session` for clean reload restoration, and enforced `isCookieCsrfSafe(req)` on cookie-authenticated mutations.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Local HTTP login hits `setSessionCookie` (`server.ts:153`) | Sets `HttpOnly; Path=/; SameSite=Lax; Max-Age=7200` |
| 2 | Proxied HTTPS login (`X-Forwarded-Proto: https`) hits `setSessionCookie` | Sets `HttpOnly; Path=/; Secure; SameSite=None; Partitioned; Max-Age=7200` |
| 3 | Cookie-only `POST /api/db/cases` without `X-Requested-With` or with cross-site `Origin` reaches `authenticateToken` (`server.ts:424`) | **HTTP 403 (`CSRF_BLOCKED`) — Handled Safely** |
| 4 | Cookie-only Viewer `POST /api/db/cases` WITH `X-Requested-With: XMLHttpRequest` passes CSRF and hits `enforceAuthorizedRole` | **HTTP 403 (`ACCESS_DENIED_403`) — Logged in SQLite** |

#### Conclusion
**Fix Verified** — Sessions survive reloads cleanly in both local and proxied preview iframes while cross-site cookie mutations are blocked.

---

### 2. Immediate Token Revocation on Role Switch, Password Rotation & Logout
#### Summary
| Field | Value |
|---|---|
| Issue Type | Stale Privileged Session Tokens After Role Switch or Credential Rotation |
| Impact | High |
| Affected File | `server.ts:221`, `server.ts:564`, `server.ts:670`, `server.ts:785` |
| Test Scenario | Admin signs in (`adminToken`) -> switches to Viewer sending `Authorization: Bearer <adminToken>` -> replays `adminToken` on `GET /api/auth/me`; registered user changes password (`token1` -> `token2`) -> replays `token1` -> logs out `token2` -> replays `token2` |

#### How It Was Fixed
Added `revokeIncomingSessionIfAny(req)` on login/registration/logout and `userTokenRevokedBefore` timestamp invalidation plus rotated token/cookie issuance on `POST /api/auth/change-password`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Admin switches to Viewer via `POST /api/auth/login` carrying `adminToken` | `adminToken` signature added to `revokedTokens`; replay on `GET /api/auth/me` returns **HTTP 401 (`SESSION_EXPIRED`)** |
| 2 | Authenticated user calls `POST /api/auth/change-password` | `userTokenRevokedBefore` set and rotated `token2` issued; `token1` replay returns **HTTP 401**, `token2` returns **HTTP 200** |
| 3 | User calls `POST /api/auth/logout` with `token2` | Cookie cleared (`Max-Age=0`) and `USER_LOGOUT` audited; `token2` replay returns **HTTP 401** |

#### Conclusion
**Fix Verified** — Downgraded, rotated, and logged-out tokens are invalidated immediately on the server.

---

### 3. Role-Based Access Control (HTTP 403), Reserved Audit Protection & Self-Escalation Guard
#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side Authorization Enforcement & Audit Log Integrity |
| Impact | High |
| Affected File | `server.ts:533`, `server.ts:1165`, `server.ts:1240` |
| Test Scenario | Authenticated Viewer calling `/api/db/sync`, `/api/db/cases`, `/api/db/cases/:id/clone`, `DELETE /api/db/cases/:id`, `/api/ai/commit-ioc`, `/api/reports/send-email`, `/api/admin/users`, and forging reserved audit action `CREATE_CASE` on `/api/audit-logs`; unauthenticated registration with `role: "admin"` |

#### How It Was Fixed
Enforced authoritative SQLite roles via `enforceAuthorizedRole` across every mutation/admin route, blocked non-viewer self-registration roles with `HTTP 403`, and expanded `RESERVED_AUDIT_ACTIONS` on `POST /api/audit-logs`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Viewer sends mutation/admin requests across all 8 protected endpoints | Every route returns **HTTP 403 (`ACCESS_DENIED_403`)** |
| 2 | Unauthenticated registration submits `"role": "admin"` | Blocked with **HTTP 403 (`ACCESS_DENIED_403`)** |
| 3 | `GET /api/audit-logs` inspected | `ACCESS_DENIED_403` entries recorded with actor, role, target, and timestamp |

#### Conclusion
**Fix Verified** — Viewer and unauthenticated callers cannot mutate cases, commit IOCs, send case reports, manage roles, or forge security audit records.

---

### 4. Email Verification Anti-Enumeration, Token Security & HTTP 429 Rate Limits
#### Summary
| Field | Value |
|---|---|
| Issue Type | Account Enumeration & Verification/Login Brute-Force Protection |
| Impact | Medium |
| Affected File | `server.ts:604`, `server.ts:816`, `server.ts:954`, `server/db.py:416` |
| Test Scenario | Unauthenticated `POST /api/auth/resend-verification` for unknown vs existing unverified email; revoked Bearer token on resend; rapid resend cooldown; 16 rapid invalid tokens on `POST /api/auth/verify-email`; 5 failed logins on `POST /api/auth/login`; isolated unit tests for SHA-256 token hashing, single-use replay, and expiry |

#### How It Was Fixed
Returned uniform `HTTP 200` responses for unauthenticated resend requests, returned `HTTP 401` on invalid/revoked Bearer tokens, added per-email 60s cooldown + IP window rate limits on resend and 15/10-min IP limits on verify-email, fixed login IP/email threshold checks, and verified token hashing/expiry/single-use enforcement in `server/test_auth_security.py`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Unauthenticated resend for missing vs existing email | Both return identical **HTTP 200** generic message; revoked Bearer returns **HTTP 401** |
| 2 | Second resend for same email within 60s | Returns **HTTP 429** with `Retry-After: 60` and logs `EMAIL_VERIFICATION_RATE_LIMITED_429` |
| 3 | Repeated invalid tokens on `POST /api/auth/verify-email` | Attempt 1 returns **HTTP 400**; burst triggers **HTTP 429** with `Retry-After` |
| 4 | 5 failed logins on throwaway email | Attempts 1–4 return **HTTP 401**; attempt 5 returns **HTTP 429** with `Retry-After: 60` and logs `LOGIN_RATE_LIMITED` |
| 5 | `python3 -m unittest` (`test_dsct.py` & `test_auth_security.py`) and `npx eslint firestore.rules` | **22/22 DSCT tests OK, 8/8 Auth/RBAC/Email-Verification tests OK, 0 Firestore rule errors** |

#### Conclusion
**Fix Verified** — Verification tokens, anti-enumeration behavior, login/verification throttling, audit trails, and all 22 DSCT unit tests pass end-to-end.
