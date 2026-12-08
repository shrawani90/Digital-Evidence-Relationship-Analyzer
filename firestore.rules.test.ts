/**
 * Firestore Rules Security Specification Tests (Dirty Dozen Adversarial Suite)
 * Run against the Firebase Emulator Suite with @firebase/rules-unit-testing.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  auth: { uid: string; email: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_PAYLOADS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Self-Assigned Admin Role Escalation on Create',
    operation: 'create',
    path: '/users/u_attacker',
    auth: { uid: 'u_attacker', email: 'attacker@example.com', email_verified: true },
    payload: { uid: 'u_attacker', displayName: 'Attacker', role: 'admin', createdAt: 'SERVER_TIMESTAMP' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Self-Assigned Investigator Role Escalation on Create',
    operation: 'create',
    path: '/users/u_attacker',
    auth: { uid: 'u_attacker', email: 'attacker@example.com', email_verified: true },
    payload: { uid: 'u_attacker', displayName: 'Attacker', role: 'investigator', createdAt: 'SERVER_TIMESTAMP' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Non-Admin Self-Update Role Escalation',
    operation: 'update',
    path: '/users/u_viewer',
    auth: { uid: 'u_viewer', email: 'viewer@example.com', email_verified: true },
    payload: { role: 'admin', updatedAt: 'SERVER_TIMESTAMP' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Missing Profile Write Bypass (Defeated Default-Allow Inversion)',
    operation: 'create',
    path: '/cases/case_bypass',
    auth: { uid: 'u_noprofile', email: 'noprofile@example.com', email_verified: true },
    payload: {
      id: 'case_bypass',
      ownerId: 'u_noprofile',
      title: 'Unauthorized Case',
      incidentType: 'Intrusion',
      status: 'open',
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Unverified Bootstrapped Admin Email Spoofing',
    operation: 'create',
    path: '/cases/case_spoof',
    auth: { uid: 'u_spoof', email: 'bambleshrawani@gmail.com', email_verified: false },
    payload: {
      id: 'case_spoof',
      ownerId: 'u_spoof',
      title: 'Spoofed Case',
      incidentType: 'Fraud',
      status: 'open',
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Cross-User Private PII Read',
    operation: 'get',
    path: '/users/u_victim/private/info',
    auth: { uid: 'u_other', email: 'other@example.com', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Shadow Field Injection on Case Create',
    operation: 'create',
    path: '/cases/case_shadow',
    auth: { uid: 'u_investigator', email: 'inv@example.com', email_verified: true },
    payload: {
      id: 'case_shadow',
      ownerId: 'u_investigator',
      title: 'Shadow Test',
      incidentType: 'Malware',
      status: 'open',
      isApproved: true,
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Immutable OwnerId Hijack on Case Update',
    operation: 'update',
    path: '/cases/case_1',
    auth: { uid: 'u_investigator', email: 'inv@example.com', email_verified: true },
    payload: { ownerId: 'u_other', title: 'Hijacked', updatedAt: 'SERVER_TIMESTAMP' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Client-Backdated Timestamp Forgery',
    operation: 'create',
    path: '/cases/case_backdated',
    auth: { uid: 'u_investigator', email: 'inv@example.com', email_verified: true },
    payload: {
      id: 'case_backdated',
      ownerId: 'u_investigator',
      title: 'Backdated Case',
      incidentType: 'Exfiltration',
      status: 'open',
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Oversized / Malformed Path Variable ID Poisoning',
    operation: 'create',
    path: `/cases/case_1/entities/${'A'.repeat(200)}`,
    auth: { uid: 'u_investigator', email: 'inv@example.com', email_verified: true },
    payload: {
      id: 'A'.repeat(200),
      caseId: 'case_1',
      ownerId: 'u_investigator',
      name: 'Oversized',
      type: 'file',
      createdAt: 'SERVER_TIMESTAMP',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Terminal Closed-Case Modification by Non-Admin',
    operation: 'update',
    path: '/cases/case_closed',
    auth: { uid: 'u_investigator', email: 'inv@example.com', email_verified: true },
    payload: { title: 'Post-Closure Edit', updatedAt: 'SERVER_TIMESTAMP' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Immutable Chain-of-Custody Audit Log Deletion',
    operation: 'delete',
    path: '/cases/case_1/audit_logs/log_1',
    auth: { uid: 'u_admin', email: 'bambleshrawani@gmail.com', email_verified: true },
    expected: 'PERMISSION_DENIED',
  },
];
