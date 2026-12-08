import { CaseStudy } from '../types';

export const DEFAULT_CASES: CaseStudy[] = [
  {
    id: 'case-darkvault',
    title: 'Operation DarkVault: Insider Exfiltration',
    description: 'Investigation into unauthorized exfiltration of proprietary quantum encryption schemas from the research laboratory.',
    incidentType: 'Insider Threat & Intellectual Property Theft',
    sampleLogs: `2026-03-24T14:32:00 [ALERT] user:alice logged_into device:Laptop1 | ip=192.168.1.105
2026-03-24T14:35:12 [INFO] device:Laptop1 modified file:passwords.kdbx | hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
2026-03-24T14:41:00 [AUDIT] user:bob accessed file:passwords.kdbx | path=/var/shared/vault/secrets.kdbx
2026-03-24T14:45:22 [TRANSFER] user:bob transmitted_to account:GhostWalletX | cve=CVE-2026-3829 email=contact@darkvault-leak.org
2026-03-24T14:50:00 [EXTERNAL] connection_from ip=45.33.32.156 to ip=192.168.1.105`,
    entities: [
      { id: 'PersonA', name: 'Person A (Alice)', type: 'person', description: 'Lead Cryptographer / System Custodian', metadata: { badge: 'SEC-8921', clearance: 'Level 4' } },
      { id: 'Laptop1', name: 'Laptop 1 (ThinkPad X1)', type: 'device', description: 'Corporate issued laptop assigned to Alice', metadata: { mac: '00:1A:2B:3C:4D:5E', os: 'Debian Hardened' } },
      { id: 'FileX', name: 'File X (passwords.kdbx)', type: 'file', description: 'Master credentials database containing root keys', metadata: { size: '4.2 MB', sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' } },
      { id: 'PersonB', name: 'Person B (Bob)', type: 'person', description: 'Contract DevOps Engineer with access logs', metadata: { badge: 'EXT-1044', clearance: 'Level 2' } },
      { id: 'AccountY', name: 'Account Y (GhostWalletX)', type: 'account', description: 'Offshore encrypted crypto escrow account', metadata: { provider: 'TornadoMixer', currency: 'Monero' } },
      { id: 'EventE1', name: 'Event E1 (Unauthorized Exfiltration)', type: 'event', description: 'High-volume outbound data transfer burst', timestamp: '2026-03-24T14:45:00Z', metadata: { protocol: 'SFTP over Tor' } },
      { id: 'IP_External', name: 'IP 45.33.32.156', type: 'ip', description: 'Known bulletproof exit node in Eastern Europe', metadata: { asn: 'AS9009', geo: 'Bucharest, RO' } }
    ],
    relations: [
      { id: 'rel-1', source: 'PersonA', target: 'Laptop1', label: 'owns', confidence: 0.99 },
      { id: 'rel-2', source: 'Laptop1', target: 'FileX', label: 'contains', confidence: 0.95 },
      { id: 'rel-3', source: 'FileX', target: 'PersonB', label: 'accessed_by', confidence: 0.92 },
      { id: 'rel-4', source: 'PersonB', target: 'AccountY', label: 'uses', confidence: 0.88 },
      { id: 'rel-5', source: 'PersonB', target: 'EventE1', label: 'triggered', confidence: 0.94 },
      { id: 'rel-6', source: 'AccountY', target: 'IP_External', label: 'connected_from', confidence: 0.85 }
    ]
  },
  {
    id: 'case-ransomware',
    title: 'Incident BlackByte: Domain Controller Ransomware',
    description: 'Lateral movement attack starting from a phishing email attachment to enterprise-wide active directory domain takeover.',
    incidentType: 'Ransomware & Active Directory Compromise',
    sampleLogs: `2026-03-28T09:12:00 [EMAIL] phish_mail sent_to user:victim_finance | email=finance-update@spoof-corp.com
2026-03-28T09:15:30 [PROC] workstation_fin01 executed file:invoice_macro.vbs | sha256=2b3e85e2b4d32e92c2df98c6913e6d1b7a2d488e01b36928e07a3c3e6cf0e357
2026-03-28T09:30:00 [AUTH] workstation_fin01 brute_forced account:svc_domain_admin | cve=CVE-2026-1029
2026-03-28T10:02:15 [C2] account:svc_domain_admin connected_to ip=194.165.16.88 | port=4444`,
    entities: [
      { id: 'Victim1', name: 'Victim (Jane Doe)', type: 'person', description: 'Financial Accountant', metadata: { dept: 'Finance' } },
      { id: 'Workstation1', name: 'Workstation FIN-01', type: 'device', description: 'Finance Department Endpoint', metadata: { ip: '10.0.4.12' } },
      { id: 'MalwareDoc', name: 'invoice_macro.vbs', type: 'file', description: 'Weaponized Word macro loader', metadata: { sha256: '2b3e85e2b4d32e92c2df98c6913e6d1b7a2d488e01b36928e07a3c3e6cf0e357' } },
      { id: 'AdminAccount', name: 'svc_domain_admin', type: 'account', description: 'Active Directory Privileged Service Account', metadata: { domain: 'CORP.INTERNAL' } },
      { id: 'DomainController', name: 'DC-CORE-01', type: 'device', description: 'Primary Windows Domain Controller', metadata: { ip: '10.0.0.5' } },
      { id: 'C2_Server', name: 'C2 IP 194.165.16.88', type: 'ip', description: 'Command & Control Relay Server', metadata: { geo: 'St. Petersburg, RU' } },
      { id: 'RansomEvent', name: 'Locker Deployment Event', type: 'event', description: 'GPO distributed Locker ransomware payload', timestamp: '2026-03-28T10:15:00Z' }
    ],
    relations: [
      { id: 'rel-r1', source: 'Victim1', target: 'Workstation1', label: 'operates', confidence: 0.99 },
      { id: 'rel-r2', source: 'Workstation1', target: 'MalwareDoc', label: 'downloaded', confidence: 0.96 },
      { id: 'rel-r3', source: 'MalwareDoc', target: 'AdminAccount', label: 'harvested_tokens_for', confidence: 0.89 },
      { id: 'rel-r4', source: 'AdminAccount', target: 'DomainController', label: 'authenticated_to', confidence: 0.97 },
      { id: 'rel-r5', source: 'DomainController', target: 'RansomEvent', label: 'broadcasted', confidence: 0.95 },
      { id: 'rel-r6', source: 'DomainController', target: 'C2_Server', label: 'beacons_to', confidence: 0.91 }
    ]
  },
  {
    id: 'case-crypto',
    title: 'Operation CoinShadow: Cross-Chain Laundering',
    description: 'DeFi protocol flash loan drain and multi-hop cryptographic asset laundering across multiple wallets and bridges.',
    incidentType: 'Cyber Fraud & Cryptocurrency Laundering',
    sampleLogs: `2026-04-01T02:00:10 [EXPLOIT] hacker_alias deployed smart_contract:DrainerV2 | cve=CVE-2026-7841
2026-04-01T02:03:00 [TX] smart_contract:DrainerV2 extracted 1400 ETH to account:MuleWallet01
2026-04-01T02:15:00 [BRIDGE] account:MuleWallet01 bridged_to account:PrivacyPoolZ
2026-04-01T02:30:00 [VPN] connection logged from ip=185.220.101.5 to gateway:NodeExit`,
    entities: [
      { id: 'SuspectShadow', name: 'Suspect (ZeroDay-X)', type: 'person', description: 'Anonymous Telegram Broker' },
      { id: 'BurnerPhone', name: 'Burner Pixel 7', type: 'device', description: 'Hardware bound to Tor router', metadata: { imei: '354892019283741' } },
      { id: 'SmartContract', name: 'DrainerV2.sol', type: 'file', description: 'Reentrancy exploit contract', metadata: { sha256: '7fa0b9432e185c7efbf1892830a6e38202b21c437812903847291a0b9432e185' } },
      { id: 'MuleWallet', name: 'Wallet 0x71C...49b', type: 'account', description: 'Initial deposit intermediary wallet' },
      { id: 'PrivacyPool', name: 'Railgun Privacy Pool', type: 'account', description: 'Zero-knowledge mixing pool' },
      { id: 'VpnIP', name: 'IP 185.220.101.5', type: 'ip', description: 'Tor Exit Node / Bulletproof Proxy' }
    ],
    relations: [
      { id: 'rel-c1', source: 'SuspectShadow', target: 'BurnerPhone', label: 'possesses' },
      { id: 'rel-c2', source: 'BurnerPhone', target: 'SmartContract', label: 'deployed' },
      { id: 'rel-c3', source: 'SmartContract', target: 'MuleWallet', label: 'routed_funds_to' },
      { id: 'rel-c4', source: 'MuleWallet', target: 'PrivacyPool', label: 'deposited_in' },
      { id: 'rel-c5', source: 'BurnerPhone', target: 'VpnIP', label: 'connected_via' }
    ]
  }
];
