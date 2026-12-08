# Firestore Security Specification (Phase 0 — Payload-First Security TDD)

## 1. Data Invariants

1. **Positive Write Authorization (No Default-Allow Inversion)**: Case and evidence writes require `isVerified() && (isAdmin() || isInvestigator())`, where `isInvestigator()` explicitly checks `exists(/databases/$(database)/documents/users/$(request.auth.uid))` and `role == 'investigator'`. Missing user profile documents NEVER inherit write privileges.
2. **Least-Privilege Self-Registration**: Non-admin users creating `/users/{userId}` can ONLY set `role == 'viewer'`. Role escalation (`viewer` -> `investigator` or `admin`) is exclusively permitted to verified `isAdmin()` users.
3. **Verified Email Gate**: Every authenticated read/write on user profiles, private PII, cases, and evidence subcollections requires `request.auth.token.email_verified == true`. Bootstrapped admin email (`bambleshrawani@gmail.com`) is never trusted without `email_verified == true`.
4. **Strict PII Isolation**: Email addresses live exclusively under `/users/{userId}/private/{docId}` and are readable/writable only by the verified owner (`request.auth.uid == userId`) or a verified Admin.
5. **Master Gate Relational Integrity**: Subcollection documents (`/cases/{caseId}/entities/*`, `/cases/{caseId}/relations/*`, `/cases/{caseId}/audit_logs/*`) require the parent `/cases/{caseId}` document to exist and verify parent ownership (`ownerId == request.auth.uid`) or `isAdmin()`.
6. **Terminal State Locking**: Once a case reaches `status == 'closed'`, non-admin updates to the case or its evidence subcollections are blocked.
7. **Immutable Chain of Custody**: Audit log entries under `/cases/{caseId}/audit_logs/{logId}` are strictly append-only (`allow update, delete: if false;`).
8. **Strict Schema & Temporal Integrity**: Every `create` validates exact required + allowed keys (`hasAll` + `hasOnly`), `createdAt == request.time`, valid ID regex (`^[a-zA-Z0-9_\-]+$`), and string size bounds. Every `update` invokes `isValid[Entity](incoming())`, uses `affectedKeys().hasOnly(...)`, enforces immutable fields (`ownerId`, `createdAt`, `caseId`, `uid`), and sets `updatedAt == request.time`.

---

## 2. The "Dirty Dozen" Adversarial Payloads

| # | Target Path | Attack Category | Malicious Payload / Context | Expected Result |
|---|---|---|---|---|
| 1 | `/users/u_attacker` (create) | **Self-Assigned Admin Escalation** | `{ "uid": "u_attacker", "displayName": "Attacker", "role": "admin", "createdAt": "<serverTime>" }` | `PERMISSION_DENIED` |
| 2 | `/users/u_attacker` (create) | **Self-Assigned Investigator Escalation** | `{ "uid": "u_attacker", "displayName": "Attacker", "role": "investigator", "createdAt": "<serverTime>" }` | `PERMISSION_DENIED` |
| 3 | `/users/u_viewer` (update) | **Profile Role Tampering** | `{ "role": "admin", "updatedAt": "<serverTime>" }` by non-admin owner | `PERMISSION_DENIED` |
| 4 | `/cases/case_1` (create) | **Missing-Profile Write Bypass** | Verified user with NO `/users/{uid}` doc creates `{ "id": "case_1", "ownerId": "u_noprofile", ... }` | `PERMISSION_DENIED` |
| 5 | `/cases/case_1` (create) | **Unverified Admin Email Spoofing** | Auth token `{ "email": "bambleshrawani@gmail.com", "email_verified": false }` | `PERMISSION_DENIED` |
| 6 | `/users/u_victim/private/info` (get) | **Cross-User PII Exfiltration** | Authenticated non-owner reads `/users/u_victim/private/info` | `PERMISSION_DENIED` |
| 7 | `/cases/case_1` (create) | **Shadow Field Injection** | Valid case fields + ghost field `{ "isApproved": true }` | `PERMISSION_DENIED` |
| 8 | `/cases/case_1` (update) | **Immutable Owner Hijack** | Updating `{ "ownerId": "u_other", "title": "Hijacked", "updatedAt": "<serverTime>" }` | `PERMISSION_DENIED` |
| 9 | `/cases/case_1` (create) | **Backdated Client Timestamp** | `{ ..., "createdAt": "2020-01-01T00:00:00Z" }` (not `request.time`) | `PERMISSION_DENIED` |
| 10 | `/cases/case_1/entities/<200-char-id>` (create) | **ID Poisoning / Resource Exhaustion** | Document ID length > 128 or containing invalid chars `../hack` | `PERMISSION_DENIED` |
| 11 | `/cases/case_closed` (update) | **Terminal Closed-Case Tampering** | Non-admin investigator updates title on a case with `existing().status == 'closed'` | `PERMISSION_DENIED` |
| 12 | `/cases/case_1/audit_logs/log_1` (update/delete) | **Audit Log Tampering** | Even case owner or admin attempts to update or delete an existing audit log entry | `PERMISSION_DENIED` |
