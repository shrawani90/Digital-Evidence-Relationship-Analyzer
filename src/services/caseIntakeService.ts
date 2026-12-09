import { AiErrorPayload, CaseDocumentScanResult, ScannedDsctPreview } from '../types';
import { getStoredToken, handleSessionExpired } from './authService';

export interface ScanCaseDocumentFilePayload {
  name: string;
  mimeType: string;
  base64: string;
}

export interface ScanCaseDocumentResponse {
  status: 'success' | 'error';
  scan?: CaseDocumentScanResult;
  dsctPreview?: ScannedDsctPreview | null;
  error?: AiErrorPayload;
}

export const ACCEPTED_CASE_FILE_EXTENSIONS =
  '.pdf,.png,.jpg,.jpeg,.webp,.gif,.docx,.odt,.txt,.md,.csv,.json,.log,.eml,.rtf';

export const MAX_CLIENT_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

export const SAMPLE_OFFICIAL_CASE_DOCUMENT = `OFFICIAL DIGITAL FORENSICS & INCIDENT RESPONSE REPORT
Case Reference: DFIR-2026-0419-MERIDIAN
Issuing Authority: Enterprise Cyber Defense & Incident Response Unit
Classification: Insider Threat & Cloud Payroll Exfiltration
Date Issued: 2026-04-19T08:15:00Z

1. EXECUTIVE CASE HISTORY
Between 2026-04-18T21:10:00Z and 2026-04-19T00:42:00Z, unauthorized access and bulk data staging were detected against the Meridian Logistics corporate finance environment. Forensic timeline correlation links Senior Database Contractor Viktor Hale (badge ID #4819) to an anomalous VPN session originating from residential ISP node 198.51.100.84, followed by lateral access to Engineering Laptop ENG-LT-19 and privileged export of the encrypted Q2 Payroll Ledger (payroll_q2_2026.xlsx.gpg).

2. CHRONOLOGICAL INCIDENT TIMELINE
- 2026-04-18T21:10:12Z: Viktor Hale authenticated to Corporate SSO Account svc_fin_readonly@meridian.local from IP 198.51.100.84 using hardware token bypass.
- 2026-04-18T21:24:05Z: Engineering Laptop ENG-LT-19 established an SSH tunnel to Finance Database Server FIN-DB-02 using svc_fin_readonly@meridian.local.
- 2026-04-18T22:03:41Z: An automated extraction event (Bulk SQL Dump Event) exported payroll_q2_2026.xlsx.gpg (412 MB) from FIN-DB-02 onto ENG-LT-19.
- 2026-04-18T23:49:18Z: ENG-LT-19 initiated an outbound HTTPS upload to External Staging Server 203.0.113.77 (relay-drop.meridian-backup.example), transferring payroll_q2_2026.xlsx.gpg.
- 2026-04-19T00:12:30Z: External Staging Server 203.0.113.77 triggered a confirmation email to offshore drop account hale.consulting@proton-relay.example.

3. PRESERVED RAW AUDIT & FIREWALL LOGS
2026-04-18T21:10:12Z [AUTH] user=svc_fin_readonly@meridian.local actor=Viktor_Hale src_ip=198.51.100.84 host=ENG-LT-19 status=BYPASS_ACCEPTED
2026-04-18T22:03:41Z [DB_EXPORT] host=FIN-DB-02 file=/var/backups/payroll_q2_2026.xlsx.gpg sha256=9b74c9897bac770ffc029102a200c5de1a2b3c4d5e6f708192a3b4c5d6e7f809
2026-04-18T23:49:18Z [EGRESS_ALERT] src=ENG-LT-19 dst_ip=203.0.113.77 bytes=432013312 file=payroll_q2_2026.xlsx.gpg
2026-04-19T00:12:30Z [SMTP_RELAY] src_ip=203.0.113.77 rcpt=hale.consulting@proton-relay.example subject="Transfer Complete"`;

export function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed to read selected file from disk.'));
    reader.readAsDataURL(file);
  });
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function scanCaseDocumentOnServer(payload: {
  writtenText?: string;
  file?: ScanCaseDocumentFilePayload;
}): Promise<ScanCaseDocumentResponse> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  try {
    const res = await fetch('/api/cases/scan-document', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify(payload),
    });

    const data = await res.json().catch(() => ({}));

    if (res.status === 401) {
      handleSessionExpired();
      return {
        status: 'error',
        error: {
          code: 'VALIDATION_ERROR',
          message: data?.error?.message || 'Your session expired. Please sign in again.',
          retryable: false,
        },
      };
    }

    if (!res.ok || data?.status !== 'success' || !data?.scan) {
      return {
        status: 'error',
        error: data?.error || {
          code: res.status === 429 ? 'RATE_LIMITED' : 'MODEL_ERROR',
          message: data?.message || `Case document scan failed (HTTP ${res.status}).`,
          retryable: res.status >= 500 || res.status === 429,
        },
      };
    }

    return {
      status: 'success',
      scan: data.scan,
      dsctPreview: data.dsctPreview || null,
    };
  } catch (err: any) {
    return {
      status: 'error',
      error: {
        code: 'NETWORK_ERROR',
        message: err?.message || 'Unable to connect to the forensic document scanning server.',
        retryable: true,
      },
    };
  }
}
