import nodemailer from 'nodemailer';

export type EmailProviderKind = 'resend' | 'sendgrid' | 'smtp' | 'unconfigured';

export interface EmailSendRequest {
  to: string;
  subject: string;
  text: string;
  html: string;
}

export interface EmailSendResult {
  sent: boolean;
  provider: EmailProviderKind;
  deliveryStatus: 'sent' | 'failed' | 'unconfigured';
  messageId?: string;
  error?: string;
}

const STRICT_EMAIL_REGEX = /^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,63}$/;

export function normalizeAndValidateEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const clean = raw.trim().toLowerCase();
  if (!clean || clean.length > 254 || /[\r\n]/.test(clean)) return null;
  if (!STRICT_EMAIL_REGEX.test(clean)) return null;
  return clean;
}

export function sanitizeHeaderText(raw: string, maxLen = 180): string {
  return String(raw || '')
    .replace(/[\r\n]+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function getActiveEmailProvider(): {
  provider: EmailProviderKind;
  configured: boolean;
  fromAddress: string;
} {
  const fromAddress = sanitizeHeaderText(
    process.env.EMAIL_FROM || 'Forensics Analyzer <no-reply@forensics.local>',
    200
  );

  if (process.env.RESEND_API_KEY && process.env.RESEND_API_KEY.trim()) {
    return { provider: 'resend', configured: true, fromAddress };
  }
  if (process.env.SENDGRID_API_KEY && process.env.SENDGRID_API_KEY.trim()) {
    return { provider: 'sendgrid', configured: true, fromAddress };
  }
  if (process.env.SMTP_HOST && process.env.SMTP_HOST.trim()) {
    return { provider: 'smtp', configured: true, fromAddress };
  }
  return { provider: 'unconfigured', configured: false, fromAddress };
}

export async function sendTransactionalEmail(req: EmailSendRequest): Promise<EmailSendResult> {
  const to = normalizeAndValidateEmail(req.to);
  if (!to) {
    return {
      sent: false,
      provider: getActiveEmailProvider().provider,
      deliveryStatus: 'failed',
      error: 'Invalid recipient email address.',
    };
  }

  const subject = sanitizeHeaderText(req.subject, 180);
  const { provider, configured, fromAddress } = getActiveEmailProvider();

  if (!configured) {
    return {
      sent: false,
      provider: 'unconfigured',
      deliveryStatus: 'unconfigured',
      error:
        'Email delivery provider is not configured on the server. Set RESEND_API_KEY, SENDGRID_API_KEY, or SMTP_HOST/SMTP_USER/SMTP_PASS in server secrets.',
    };
  }

  // 1. Resend Transactional Email API
  if (provider === 'resend') {
    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY!.trim()}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromAddress,
          to: [to],
          subject,
          html: req.html,
          text: req.text,
        }),
      });
      const data: any = await res.json().catch(() => ({}));
      if (!res.ok) {
        return {
          sent: false,
          provider: 'resend',
          deliveryStatus: 'failed',
          error: data?.message || `Resend API error (HTTP ${res.status}).`,
        };
      }
      return {
        sent: true,
        provider: 'resend',
        deliveryStatus: 'sent',
        messageId: data?.id ? String(data.id) : undefined,
      };
    } catch (err: any) {
      return {
        sent: false,
        provider: 'resend',
        deliveryStatus: 'failed',
        error: err?.message || 'Failed to connect to Resend API.',
      };
    }
  }

  // 2. SendGrid Transactional Email API
  if (provider === 'sendgrid') {
    try {
      const fromEmailMatch = fromAddress.match(/<([^>]+)>/);
      const fromEmail = fromEmailMatch ? fromEmailMatch[1].trim() : fromAddress;
      const fromName = fromEmailMatch
        ? fromAddress.replace(/<[^>]+>/, '').trim()
        : 'Digital Evidence Relationship Analyzer';

      const res = await fetch('https://api.sendgrid.com/v3/mail/send', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.SENDGRID_API_KEY!.trim()}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          personalizations: [{ to: [{ email: to }] }],
          from: { email: fromEmail, name: fromName || undefined },
          subject,
          content: [
            { type: 'text/plain', value: req.text },
            { type: 'text/html', value: req.html },
          ],
        }),
      });
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        return {
          sent: false,
          provider: 'sendgrid',
          deliveryStatus: 'failed',
          error: errBody.slice(0, 200) || `SendGrid API error (HTTP ${res.status}).`,
        };
      }
      return {
        sent: true,
        provider: 'sendgrid',
        deliveryStatus: 'sent',
        messageId: res.headers.get('x-message-id') || undefined,
      };
    } catch (err: any) {
      return {
        sent: false,
        provider: 'sendgrid',
        deliveryStatus: 'failed',
        error: err?.message || 'Failed to connect to SendGrid API.',
      };
    }
  }

  // 3. Standard SMTP via Nodemailer
  try {
    const port = Number(process.env.SMTP_PORT || 587);
    const secure =
      process.env.SMTP_SECURE === 'true' ||
      process.env.SMTP_SECURE === '1' ||
      port === 465;

    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST!.trim(),
      port: Number.isFinite(port) && port > 0 ? port : 587,
      secure,
      auth:
        process.env.SMTP_USER && process.env.SMTP_PASS
          ? {
              user: process.env.SMTP_USER.trim(),
              pass: process.env.SMTP_PASS,
            }
          : undefined,
    });

    const info = await transporter.sendMail({
      from: fromAddress,
      to,
      subject,
      text: req.text,
      html: req.html,
    });

    return {
      sent: true,
      provider: 'smtp',
      deliveryStatus: 'sent',
      messageId: info.messageId,
    };
  } catch (err: any) {
    return {
      sent: false,
      provider: 'smtp',
      deliveryStatus: 'failed',
      error: err?.message || 'SMTP delivery failed.',
    };
  }
}

export function buildVerificationEmailContent(params: {
  recipientName: string;
  verificationUrl: string;
  verificationToken: string;
  expiresMinutes: number;
}): { subject: string; text: string; html: string } {
  const safeName = escapeHtml(params.recipientName);
  const safeUrl = escapeHtml(params.verificationUrl);
  const safeToken = escapeHtml(params.verificationToken);

  const subject = 'Verify your email — Digital Evidence Relationship Analyzer';
  const text = [
    `Hello ${params.recipientName},`,
    '',
    'Please verify your email address for your Digital Evidence Relationship Analyzer account.',
    '',
    `Verification Link (expires in ${params.expiresMinutes} minutes):`,
    params.verificationUrl,
    '',
    `Single-Use Verification Token: ${params.verificationToken}`,
    '',
    'If you did not request this verification, you can safely ignore this message.',
  ].join('\n');

  const html = `
  <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#080C14; color:#E2E8F0; padding:24px; border-radius:12px;">
    <div style="max-width:560px; margin:0 auto; background:#0D131F; border:1px solid #1C2636; border-radius:12px; padding:24px;">
      <h2 style="margin:0 0 8px; color:#FFFFFF; font-size:18px;">Verify Your Analyst Email Address</h2>
      <p style="margin:0 0 16px; color:#94A3B8; font-size:13px; line-height:1.5;">
        Hello <strong style="color:#F8FAFC;">${safeName}</strong>, confirm your email address to complete verification on your Digital Evidence Relationship Analyzer account.
      </p>
      <div style="margin:20px 0;">
        <a href="${safeUrl}" style="display:inline-block; background:#4F46E5; color:#FFFFFF; text-decoration:none; font-weight:600; font-size:13px; padding:10px 18px; border-radius:8px;">
          Verify Email Address
        </a>
      </div>
      <p style="margin:12px 0 6px; color:#94A3B8; font-size:12px;">
        Or paste this single-use verification token in your Account Profile (expires in ${params.expiresMinutes} minutes):
      </p>
      <div style="background:#080C14; border:1px solid #243247; border-radius:8px; padding:10px 12px; font-family:monospace; font-size:12px; color:#A5B4FC; word-break:break-all;">
        ${safeToken}
      </div>
      <p style="margin:18px 0 0; color:#64748B; font-size:11px;">
        Single-use link &bull; Expires in ${params.expiresMinutes} minutes. If you did not create this account, ignore this email.
      </p>
    </div>
  </div>`;

  return { subject, text, html };
}

export function buildCaseReportEmailContent(params: {
  caseId: string;
  caseTitle: string;
  incidentType: string;
  description: string;
  senderName: string;
  senderRole: string;
  reportType: 'case_summary' | 'alert';
  entityCount: number;
  relationCount: number;
  indirectPaths: Array<{ source: string; target: string; hops: number; path: string[] }>;
  extractedIocs: string[];
  customNote?: string;
  generatedAt: string;
}): { subject: string; text: string; html: string } {
  const prefix = params.reportType === 'alert' ? '[FORENSIC ALERT]' : '[CASE REPORT]';
  const subject = sanitizeHeaderText(`${prefix} ${params.caseTitle} (${params.caseId})`, 180);

  const safeTitle = escapeHtml(params.caseTitle);
  const safeCaseId = escapeHtml(params.caseId);
  const safeIncident = escapeHtml(params.incidentType);
  const safeDesc = escapeHtml(params.description || 'No description provided.');
  const safeSender = escapeHtml(`${params.senderName} (${params.senderRole})`);
  const safeNote = params.customNote ? escapeHtml(params.customNote) : '';
  const safeTime = escapeHtml(params.generatedAt);

  const pathLinesText = params.indirectPaths
    .slice(0, 10)
    .map((p, i) => `${i + 1}. ${p.source} -> ${p.target} (${p.hops} hops): ${p.path.join(' -> ')}`);

  const pathItemsHtml = params.indirectPaths
    .slice(0, 10)
    .map(
      (p) =>
        `<li style="margin:4px 0; font-family:monospace; font-size:12px; color:#CBD5E1;">${escapeHtml(
          p.source
        )} &rarr; ${escapeHtml(p.target)} (${p.hops} hops): ${escapeHtml(p.path.join(' -> '))}</li>`
    )
    .join('');

  const iocItemsHtml = params.extractedIocs
    .slice(0, 15)
    .map(
      (ioc) =>
        `<span style="display:inline-block; background:#080C14; border:1px solid #243247; color:#67E8F9; font-family:monospace; font-size:11px; padding:3px 7px; border-radius:6px; margin:2px;">${escapeHtml(
          ioc
        )}</span>`
    )
    .join('');

  const text = [
    `${prefix} Digital Evidence Relationship Analyzer`,
    `Case: ${params.caseTitle} (${params.caseId})`,
    `Incident Type: ${params.incidentType}`,
    `Sent By: ${params.senderName} (${params.senderRole})`,
    `Timestamp: ${params.generatedAt}`,
    '',
    params.customNote ? `Investigator Note:\n${params.customNote}\n` : '',
    `Summary: ${params.description}`,
    `Entities: ${params.entityCount} | Direct Relations: ${params.relationCount} | Multi-Hop Paths (R+): ${params.indirectPaths.length}`,
    '',
    pathLinesText.length ? `Key Transitive Closure Paths:\n${pathLinesText.join('\n')}` : 'No indirect paths recorded.',
    '',
    params.extractedIocs.length ? `Extracted IOCs: ${params.extractedIocs.slice(0, 15).join(', ')}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const html = `
  <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#080C14; color:#E2E8F0; padding:24px;">
    <div style="max-width:640px; margin:0 auto; background:#0D131F; border:1px solid #1C2636; border-radius:12px; padding:24px;">
      <div style="font-size:11px; font-family:monospace; color:${
        params.reportType === 'alert' ? '#FB7185' : '#818CF8'
      }; text-transform:uppercase; letter-spacing:0.08em; margin-bottom:6px;">
        ${params.reportType === 'alert' ? 'Forensic Security Alert' : 'Forensic Case Report Summary'}
      </div>
      <h2 style="margin:0 0 6px; color:#FFFFFF; font-size:18px;">${safeTitle}</h2>
      <p style="margin:0 0 16px; color:#94A3B8; font-size:12px; font-family:monospace;">
        Case ID: ${safeCaseId} &bull; ${safeIncident} &bull; ${safeTime}
      </p>
      ${
        safeNote
          ? `<div style="background:#121A29; border-left:3px solid #6366F1; padding:10px 12px; margin-bottom:16px; font-size:13px; color:#E2E8F0;">${safeNote}</div>`
          : ''
      }
      <p style="margin:0 0 16px; color:#CBD5E1; font-size:13px; line-height:1.5;">${safeDesc}</p>
      <table style="width:100%; border-collapse:collapse; margin-bottom:16px; font-family:monospace; font-size:12px;">
        <tr>
          <td style="padding:8px; background:#080C14; border:1px solid #1C2636;">Entities: <strong style="color:#FFFFFF;">${params.entityCount}</strong></td>
          <td style="padding:8px; background:#080C14; border:1px solid #1C2636;">Relations: <strong style="color:#FFFFFF;">${params.relationCount}</strong></td>
          <td style="padding:8px; background:#080C14; border:1px solid #1C2636;">Indirect Paths (R+): <strong style="color:#A78BFA;">${params.indirectPaths.length}</strong></td>
        </tr>
      </table>
      ${
        pathItemsHtml
          ? `<h3 style="margin:14px 0 6px; color:#FFFFFF; font-size:13px;">Discovered Transitive Closure Paths</h3><ol style="padding-left:18px; margin:0 0 16px;">${pathItemsHtml}</ol>`
          : ''
      }
      ${
        iocItemsHtml
          ? `<h3 style="margin:14px 0 6px; color:#FFFFFF; font-size:13px;">Extracted Indicators of Compromise (IOCs)</h3><div style="margin-bottom:16px;">${iocItemsHtml}</div>`
          : ''
      }
      <div style="border-top:1px solid #1C2636; padding-top:12px; font-size:11px; color:#64748B; font-family:monospace;">
        Dispatched by ${safeSender} via Digital Evidence Relationship Analyzer (Chain-of-Custody Audit Logged).
      </div>
    </div>
  </div>`;

  return { subject, text, html };
}
