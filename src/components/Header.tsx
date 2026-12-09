import React, { useState, useRef, useEffect } from 'react';
import { User } from '../types';
import {
  Shield,
  Network,
  Database,
  Layers,
  Link2,
  Cpu,
  FileSearch,
  FolderTree,
  FileText,
  Activity,
  Terminal,
  FolderOpen,
  ChevronDown,
  Presentation,
  CheckCircle2,
  Check,
  Scale,
  History,
  User as UserIcon,
  KeyRound,
  Sparkles,
  Plus,
  Loader2,
  Lock,
  ShieldCheck,
  UserCheck,
  FileDown,
} from 'lucide-react';

export type ActiveTab =
  | 'graph'
  | 'database'
  | 'sql_db'
  | 'ai_assistant'
  | 'sets'
  | 'relations'
  | 'automata'
  | 'regex'
  | 'cfg'
  | 'pda';

export type DemoRoleTarget = 'guest' | 'viewer' | 'investigator' | 'admin';

interface HeaderProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  onOpenReport: () => void;
  engineStatus: string;
  indirectCount: number;
  currentUser: User;
  activeCaseTitle: string;
  onOpenCaseDashboard: () => void;
  onOpenNewCase: () => void;
  onOpenDemo: () => void;
  onOpenTests: () => void;
  onOpenLimitations: () => void;
  onOpenAudit: () => void;
  onOpenProfile: () => void;
  onOpenAuth: () => void;
  onQuickSwitchRole?: (target: DemoRoleTarget) => Promise<void>;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onSelectTab,
  onOpenReport,
  engineStatus,
  indirectCount,
  currentUser,
  activeCaseTitle,
  onOpenCaseDashboard,
  onOpenNewCase,
  onOpenDemo,
  onOpenTests,
  onOpenLimitations,
  onOpenAudit,
  onOpenProfile,
  onOpenAuth,
  onQuickSwitchRole,
}) => {
  const primaryTabs: Array<{
    id: ActiveTab;
    label: string;
    compactLabel: string;
    fullTitle: string;
    icon: React.ComponentType<{ className?: string }>;
    metaCount?: number;
  }> = [
    {
      id: 'graph',
      label: 'Evidence Graph',
      compactLabel: 'Graph',
      fullTitle: 'Interactive Evidence Relationship Graph & Path Finder',
      icon: Network,
      metaCount: indirectCount > 0 ? indirectCount : undefined,
    },
    {
      id: 'database',
      label: 'Evidence Database',
      compactLabel: 'Database',
      fullTitle: 'Evidence Database — Entities, Relations & CSV/JSON Import',
      icon: Database,
    },
    {
      id: 'sql_db',
      label: 'SQLite & n-ary Relations',
      compactLabel: 'SQLite',
      fullTitle: 'SQLite Relational Schema, Recursive CTE vs. Warshall & Benchmarks',
      icon: Activity,
    },
    {
      id: 'ai_assistant',
      label: 'AI Assistant',
      compactLabel: 'AI Lab',
      fullTitle: 'Fact-Grounded Investigation AI Assistant',
      icon: Sparkles,
    },
  ];

  const dsctUnitTabs: Array<{
    id: ActiveTab;
    unitCode: string;
    label: string;
    fullTitle: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: 'sets', unitCode: 'U1', label: 'Sets', fullTitle: 'Unit 1: Formal Set Theory & 3-Set Inclusion-Exclusion', icon: Layers },
    { id: 'relations', unitCode: 'U2', label: 'Relations', fullTitle: 'Unit 2: Relations, Warshall Closure & Functions', icon: Link2 },
    { id: 'automata', unitCode: 'U3', label: 'Automata', fullTitle: 'Unit 3: Finite Automata & NFA-to-DFA Subset Construction', icon: Cpu },
    { id: 'regex', unitCode: 'U4', label: 'Regex IOCs', fullTitle: 'Unit 4: Regular Expressions & Log IOC Extraction', icon: FileSearch },
    { id: 'cfg', unitCode: 'U5', label: 'CFG', fullTitle: 'Unit 5: Context-Free Grammars & Parse Trees', icon: FolderTree },
    { id: 'pda', unitCode: 'U6', label: 'PDA', fullTitle: 'Unit 6: Pushdown Automata & Stack Memory', icon: Terminal },
  ];

  const roleStyle = {
    admin: {
      text: 'text-indigo-300',
      dot: 'bg-indigo-400',
      badge: 'bg-indigo-950/80 border-indigo-700/60 text-indigo-300',
      summary: 'Full access · Case CRUD, SQLite sync & RBAC directory',
    },
    investigator: {
      text: 'text-sky-300',
      dot: 'bg-sky-400',
      badge: 'bg-sky-950/80 border-sky-700/60 text-sky-300',
      summary: 'Read + Write · Create/clone/delete cases & email reports',
    },
    viewer: {
      text: 'text-amber-300',
      dot: 'bg-amber-400',
      badge: 'bg-amber-950/80 border-amber-700/60 text-amber-300',
      summary: 'Read-Only · Server enforces HTTP 403 on write actions',
    },
  }[currentUser.role] || {
    text: 'text-slate-300',
    dot: 'bg-slate-400',
    badge: 'bg-slate-900 border-slate-700 text-slate-300',
    summary: 'Read-Only session',
  };

  const activeDsctUnit = dsctUnitTabs.find((t) => t.id === activeTab) || null;
  const isDsctTabActive = Boolean(activeDsctUnit);
  const ActiveDsctIcon = activeDsctUnit?.icon || Layers;

  const [isDsctMenuOpen, setIsDsctMenuOpen] = useState(false);
  const [isRoleMenuOpen, setIsRoleMenuOpen] = useState(false);
  const [switchingRole, setSwitchingRole] = useState<DemoRoleTarget | null>(null);
  const [downloadingProjectPdf, setDownloadingProjectPdf] = useState(false);

  const dsctDropdownRef = useRef<HTMLDivElement>(null);
  const roleDropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!isDsctMenuOpen && !isRoleMenuOpen) return;

    const handleClickOutside = (event: MouseEvent) => {
      if (
        isDsctMenuOpen &&
        dsctDropdownRef.current &&
        !dsctDropdownRef.current.contains(event.target as Node)
      ) {
        setIsDsctMenuOpen(false);
      }
      if (
        isRoleMenuOpen &&
        roleDropdownRef.current &&
        !roleDropdownRef.current.contains(event.target as Node)
      ) {
        setIsRoleMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsDsctMenuOpen(false);
        setIsRoleMenuOpen(false);
      }
    };

    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isDsctMenuOpen, isRoleMenuOpen]);

  const handleRoleSwitch = async (target: DemoRoleTarget) => {
    if (!onQuickSwitchRole) return;
    setSwitchingRole(target);
    try {
      await onQuickSwitchRole(target);
      setIsRoleMenuOpen(false);
    } finally {
      setSwitchingRole(null);
    }
  };

  const handleDownloadProjectPdf = async () => {
    if (downloadingProjectPdf) return;
    setDownloadingProjectPdf(true);
    try {
      const res = await fetch('/api/project-overview.pdf', { credentials: 'same-origin' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'Digital_Evidence_Relationship_Analyzer_Overview.pdf';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    } catch {
      // Fallback: silent catch, user can retry
    } finally {
      setDownloadingProjectPdf(false);
    }
  };

  const isGuest = currentUser.id === 'usr_guest';

  return (
    <header className="bg-[#0D131F] border-b border-[#1C2636] text-slate-100 flex flex-col shrink-0 z-30">
      {/* Tier 1: Responsive Brand, Case Controls, Utility Actions & Quick RBAC Switcher */}
      <div className="px-3 sm:px-5 min-h-14 py-1.5 flex items-center justify-between gap-2 sm:gap-3 border-b border-[#1C2636]">
        {/* Left: Brand + Active Case Switcher + New Case */}
        <div className="flex items-center gap-2 sm:gap-2.5 min-w-0 flex-1">
          <div
            className="flex items-center gap-2 shrink-0"
            title="Digital Evidence Relationship Analyzer"
          >
            <div className="w-8 h-8 rounded-lg bg-[#121A29] border border-[#243247] flex items-center justify-center text-indigo-400 shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            <h1 className="hidden xl:block text-[14px] font-semibold tracking-tight text-slate-100 whitespace-nowrap">
              Digital Evidence Relationship Analyzer
            </h1>
            <span className="hidden md:block xl:hidden text-[13px] font-semibold tracking-tight text-slate-100 whitespace-nowrap">
              Evidence Analyzer
            </span>
            <span className="md:hidden text-[13px] font-semibold tracking-tight text-slate-100 whitespace-nowrap">
              DERA
            </span>
          </div>

          <span className="hidden sm:block h-5 w-px bg-[#1C2636] shrink-0" aria-hidden="true" />

          {/* Active Case Context Switcher */}
          <button
            onClick={onOpenCaseDashboard}
            className="flex items-center gap-1.5 sm:gap-2 h-8 px-2 sm:px-2.5 rounded-lg bg-[#090E18] hover:bg-[#121A29] border border-[#1C2636] hover:border-[#29364D] text-xs transition-colors min-w-0 max-w-[130px] sm:max-w-[180px] md:max-w-[220px] xl:max-w-[280px]"
            title={`${activeCaseTitle} — Search, filter, switch, clone, delete, or export JSON/CSV snapshots`}
          >
            <FolderOpen className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span className="text-slate-200 font-medium truncate" title={activeCaseTitle}>
              {activeCaseTitle}
            </span>
            <ChevronDown className="w-3.5 h-3.5 text-slate-500 shrink-0" />
          </button>

          {/* Direct + New Case Trigger */}
          <button
            onClick={onOpenNewCase}
            className="flex items-center gap-1.5 h-8 px-2 sm:px-2.5 rounded-lg bg-indigo-600/15 hover:bg-indigo-600/25 border border-indigo-500/40 hover:border-indigo-400/60 text-indigo-200 hover:text-white text-xs font-medium transition-colors whitespace-nowrap shrink-0"
            title="Create a new forensic case file"
          >
            <Plus className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span className="hidden sm:inline">New Case</span>
          </button>

          <span
            className="hidden 2xl:inline text-[11px] font-mono tabular-nums text-slate-500 whitespace-nowrap truncate max-w-[180px]"
            title={engineStatus}
          >
            {engineStatus}
          </span>
        </div>

        {/* Right: Responsive Utility Group, Primary Report CTA & Role/Account Switcher */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          {/* Unified Forensic Tools Strip (Full labels on xl+, compact icons with tooltips on smaller viewports) */}
          <div className="flex items-center bg-[#090E18] border border-[#1C2636] rounded-lg p-0.5">
            <button
              onClick={onOpenDemo}
              className="hidden sm:flex items-center gap-1.5 h-7 px-2 xl:px-2.5 rounded-md text-xs font-medium text-slate-300 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap"
              title="Open 5-Minute Presentation Walkthrough"
            >
              <Presentation className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="hidden xl:inline">Demo</span>
            </button>
            <button
              onClick={onOpenTests}
              className="flex items-center gap-1.5 h-7 px-2 xl:px-2.5 rounded-md text-xs font-medium text-slate-300 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap"
              title="Run 22 Automated Python DSCT Unit Tests"
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400/80 shrink-0" />
              <span className="hidden xl:inline tabular-nums">22 Tests</span>
            </button>
            <button
              onClick={onOpenLimitations}
              className="hidden md:flex items-center gap-1.5 h-7 px-2 xl:px-2.5 rounded-md text-xs font-medium text-slate-300 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap"
              title="System Limitations & O(n³) Scaling Analysis"
            >
              <Scale className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="hidden xl:inline">Limitations</span>
            </button>
            <button
              onClick={onOpenAudit}
              className="flex items-center gap-1.5 h-7 px-2 xl:px-2.5 rounded-md text-xs font-medium text-slate-300 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap"
              title="Filterable Audit & Email Delivery Log (SQLite)"
            >
              <History className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="hidden xl:inline">Audit Log</span>
            </button>
            <button
              type="button"
              onClick={handleDownloadProjectPdf}
              disabled={downloadingProjectPdf}
              className="flex items-center gap-1.5 h-7 px-2 xl:px-2.5 rounded-md text-xs font-medium text-slate-300 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap disabled:opacity-50"
              title="Download Project Overview & Architecture Guide (PDF)"
            >
              {downloadingProjectPdf ? (
                <Loader2 className="w-3.5 h-3.5 text-indigo-400 animate-spin shrink-0" />
              ) : (
                <FileDown className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
              )}
              <span className="hidden 2xl:inline">Project PDF</span>
            </button>
          </div>

          {/* Primary Case Report CTA */}
          <button
            onClick={onOpenReport}
            className="flex items-center gap-1.5 h-8 px-2.5 lg:px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition-colors whitespace-nowrap shrink-0"
            title="Open Exportable Forensic Case Report & Email Delivery"
          >
            <FileText className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden lg:inline">Case Report</span>
            <span className="hidden sm:inline lg:hidden">Report</span>
          </button>

          <span className="hidden sm:block h-5 w-px bg-[#1C2636] shrink-0" aria-hidden="true" />

          {/* Role Indicator + Quick Demo Role Switcher Dropdown */}
          <div ref={roleDropdownRef} className="relative flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => {
                setIsRoleMenuOpen((prev) => !prev);
                setIsDsctMenuOpen(false);
              }}
              aria-haspopup="menu"
              aria-expanded={isRoleMenuOpen}
              className={`flex items-center gap-1.5 h-8 px-2 sm:px-2.5 rounded-lg border text-xs transition-colors whitespace-nowrap ${
                isRoleMenuOpen
                  ? 'bg-[#121A29] border-indigo-500/60 text-white'
                  : 'bg-[#090E18] hover:bg-[#121A29] border-[#1C2636] hover:border-[#29364D] text-slate-200'
              }`}
              title={`Active Role: ${currentUser.role.toUpperCase()} (${currentUser.name}) — Click to switch demo RBAC role or view profile`}
            >
              <span className={`w-2 h-2 rounded-full shrink-0 ${roleStyle.dot}`} />
              <span
                className="hidden lg:inline font-medium text-slate-200 max-w-[78px] truncate"
                title={currentUser.name}
              >
                {currentUser.name.split(' ')[0]}
              </span>
              <span className={`font-mono text-[11px] capitalize font-semibold ${roleStyle.text}`}>
                {currentUser.role}
              </span>
              <ChevronDown
                className={`w-3 h-3 text-slate-400 transition-transform ${
                  isRoleMenuOpen ? 'rotate-180 text-indigo-400' : ''
                }`}
              />
            </button>

            {isRoleMenuOpen && (
              <div
                role="menu"
                aria-label="Active role and quick demo RBAC switcher"
                className="absolute right-0 top-[calc(100%+6px)] w-80 bg-[#0D131F] border border-[#243247] rounded-xl shadow-2xl p-2 z-50 space-y-2"
              >
                {/* Current Session Summary */}
                <div className="p-2.5 rounded-lg bg-[#080C14] border border-[#1C2636] space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white truncate" title={currentUser.name}>
                      {currentUser.name}
                    </span>
                    <span
                      className={`text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border ${roleStyle.badge}`}
                    >
                      {currentUser.role}
                    </span>
                  </div>
                  <p className="text-[11px] font-mono text-slate-400 truncate" title={currentUser.email}>
                    {currentUser.email}
                  </p>
                  <p className="text-[11px] text-slate-400 leading-snug pt-0.5">
                    {roleStyle.summary}
                  </p>
                </div>

                {/* Real Server-Authenticated Demo Role Switcher */}
                {onQuickSwitchRole && (
                  <div className="space-y-1">
                    <div className="px-2 flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-500">
                      <span>Quick Demo Role Switch</span>
                      <span className="text-emerald-400/90">Real Server Auth</span>
                    </div>
                    {(
                      [
                        {
                          id: 'guest' as DemoRoleTarget,
                          label: 'Guest Viewer',
                          sub: 'Unauthenticated · Triggers HTTP 403 on writes',
                          icon: Lock,
                          active: isGuest,
                        },
                        {
                          id: 'viewer' as DemoRoleTarget,
                          label: 'Court Auditor (Viewer)',
                          sub: 'Signed-in read-only · HTTP 403 + Audit log',
                          icon: UserIcon,
                          active: !isGuest && currentUser.role === 'viewer',
                        },
                        {
                          id: 'investigator' as DemoRoleTarget,
                          label: 'Lead Investigator',
                          sub: 'Create/clone/delete cases & send reports',
                          icon: UserCheck,
                          active: currentUser.role === 'investigator',
                        },
                        {
                          id: 'admin' as DemoRoleTarget,
                          label: 'Chief Administrator',
                          sub: 'Full access + User RBAC directory control',
                          icon: ShieldCheck,
                          active: currentUser.role === 'admin',
                        },
                      ] as const
                    ).map((opt) => {
                      const Icon = opt.icon;
                      const isBusy = switchingRole === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          role="menuitem"
                          disabled={switchingRole !== null}
                          onClick={() => handleRoleSwitch(opt.id)}
                          title={`${opt.label} — ${opt.sub}`}
                          className={`w-full flex items-start gap-2.5 px-2.5 py-2 rounded-lg text-left transition-colors disabled:opacity-60 ${
                            opt.active
                              ? 'bg-[#172338] border border-indigo-500/40 text-white'
                              : 'hover:bg-[#121A29] border border-transparent text-slate-300'
                          }`}
                        >
                          <div className="mt-0.5 text-slate-400 shrink-0">
                            {isBusy ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-400" />
                            ) : (
                              <Icon className={`w-3.5 h-3.5 ${opt.active ? 'text-indigo-400' : ''}`} />
                            )}
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="text-xs font-medium truncate">{opt.label}</div>
                            <div className="text-[10px] text-slate-400 truncate">{opt.sub}</div>
                          </div>
                          {opt.active && <Check className="w-3.5 h-3.5 text-indigo-400 mt-0.5 shrink-0" />}
                        </button>
                      );
                    })}
                  </div>
                )}

                {/* Profile & Full Auth Actions */}
                <div className="pt-1.5 border-t border-[#1C2636] grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setIsRoleMenuOpen(false);
                      onOpenProfile();
                    }}
                    title="Open user profile, email verification, and role directory"
                    className="h-8 px-2.5 rounded-lg bg-[#080C14] hover:bg-[#141E30] border border-[#1C2636] text-xs font-medium text-slate-200 flex items-center justify-center gap-1.5 transition-colors"
                  >
                    <UserIcon className="w-3.5 h-3.5 text-slate-400" />
                    <span>Profile</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setIsRoleMenuOpen(false);
                      onOpenAuth();
                    }}
                    title="Sign in, register a new account, or verify email"
                    className="h-8 px-2.5 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/30 border border-indigo-500/40 text-xs font-medium text-indigo-200 flex items-center justify-center gap-1.5 transition-colors"
                  >
                    <KeyRound className="w-3.5 h-3.5 text-indigo-400" />
                    <span>Sign In / Reg</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Tier 2: Primary Forensic Workspace Views | DSCT Modules Dropdown (Units 1-6) */}
      <div className="relative px-3 sm:px-5 h-11 bg-[#0A0F19] flex items-center justify-between gap-2 sm:gap-4">
        {/* Primary Forensic Views — Compact responsive labels prevent clipping in narrow viewports */}
        <nav
          aria-label="Primary forensic views"
          className="flex items-center gap-0.5 sm:gap-1 h-full min-w-0 overflow-x-auto scrollbar-none"
        >
          {primaryTabs.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => {
                  onSelectTab(tab.id);
                  setIsDsctMenuOpen(false);
                }}
                title={tab.fullTitle}
                className={`relative flex items-center gap-1.5 sm:gap-2 h-full px-2 sm:px-3 text-xs font-medium whitespace-nowrap transition-colors shrink-0 ${
                  isActive ? 'text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 shrink-0 ${isActive ? 'text-indigo-400' : 'text-slate-500'}`} />
                <span className="hidden md:inline">{tab.label}</span>
                <span className="md:hidden">{tab.compactLabel}</span>
                {tab.metaCount !== undefined && (
                  <span className="font-mono tabular-nums text-[11px] text-violet-400/90">
                    +{tab.metaCount}
                  </span>
                )}
                {isActive && (
                  <span
                    className="absolute bottom-0 left-1.5 right-1.5 h-[2px] bg-indigo-500 rounded-t-full"
                    aria-hidden="true"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* DSCT Syllabus Modules Dropdown (Units 1-6) */}
        <div ref={dsctDropdownRef} className="relative flex items-center gap-2 shrink-0">
          <span className="hidden sm:block h-4 w-px bg-[#1C2636]" aria-hidden="true" />
          <button
            type="button"
            onClick={() => {
              setIsDsctMenuOpen((prev) => !prev);
              setIsRoleMenuOpen(false);
            }}
            aria-haspopup="menu"
            aria-expanded={isDsctMenuOpen}
            title={
              activeDsctUnit
                ? `${activeDsctUnit.fullTitle} — Click to switch DSCT syllabus module`
                : 'Select DSCT Syllabus Module (Units 1–6)'
            }
            className={`flex items-center gap-1.5 sm:gap-2 h-8 px-2.5 sm:px-3 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap ${
              isDsctTabActive
                ? 'bg-[#141E33] border-indigo-500/60 text-white'
                : isDsctMenuOpen
                ? 'bg-[#121A29] border-[#2E3F5C] text-white'
                : 'bg-[#0D131F] border-[#1C2636] hover:border-[#29364D] text-slate-300 hover:text-white'
            }`}
          >
            <ActiveDsctIcon
              className={`w-3.5 h-3.5 shrink-0 ${
                isDsctTabActive ? 'text-indigo-400' : 'text-slate-400'
              }`}
            />
            <span className="hidden sm:inline">DSCT Modules</span>
            <span className="sm:hidden">DSCT</span>
            {activeDsctUnit ? (
              <span className="flex items-center gap-1 text-[11px] font-mono text-indigo-300 bg-indigo-950/70 border border-indigo-800/60 px-1.5 py-0.5 rounded">
                <span>{activeDsctUnit.unitCode}</span>
                <span className="hidden sm:inline font-sans text-indigo-200">{activeDsctUnit.label}</span>
              </span>
            ) : (
              <span className="font-mono text-[10px] text-slate-500">U1–U6</span>
            )}
            <ChevronDown
              className={`w-3.5 h-3.5 text-slate-400 transition-transform duration-150 ${
                isDsctMenuOpen ? 'rotate-180 text-indigo-400' : ''
              }`}
            />
          </button>

          {isDsctMenuOpen && (
            <div
              role="menu"
              aria-label="DSCT syllabus modules"
              className="absolute right-0 top-[calc(100%+6px)] w-80 max-w-[calc(100vw-24px)] bg-[#0D131F] border border-[#243247] rounded-xl shadow-2xl p-1.5 z-50"
            >
              <div className="px-2.5 py-1.5 mb-1 border-b border-[#1C2636] flex items-center justify-between">
                <span className="text-[11px] font-semibold text-slate-300">
                  DSCT Syllabus Modules
                </span>
                <span className="text-[10px] font-mono text-slate-500">Units 1–6</span>
              </div>

              <div className="space-y-0.5">
                {dsctUnitTabs.map((unit) => {
                  const Icon = unit.icon;
                  const isActive = activeTab === unit.id;
                  const subtitle = unit.fullTitle.replace(/^Unit \d+:\s*/, '');
                  return (
                    <button
                      key={unit.id}
                      type="button"
                      role="menuitem"
                      title={unit.fullTitle}
                      onClick={() => {
                        onSelectTab(unit.id);
                        setIsDsctMenuOpen(false);
                      }}
                      className={`w-full flex items-start gap-2.5 px-2.5 py-2 rounded-lg text-left transition-colors ${
                        isActive
                          ? 'bg-[#172338] text-white border border-indigo-500/40'
                          : 'text-slate-300 hover:bg-[#121A29] hover:text-white border border-transparent'
                      }`}
                    >
                      <div
                        className={`mt-0.5 p-1.5 rounded-md border shrink-0 ${
                          isActive
                            ? 'bg-indigo-950/70 border-indigo-700/60 text-indigo-400'
                            : 'bg-[#090E18] border-[#1C2636] text-slate-400'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                              isActive
                                ? 'bg-indigo-600/25 text-indigo-300'
                                : 'bg-[#080C14] text-slate-400'
                            }`}
                          >
                            {unit.unitCode}
                          </span>
                          <span className="text-xs font-semibold truncate">{unit.label}</span>
                        </div>
                        <p className="text-[11px] text-slate-400 truncate mt-0.5">
                          {subtitle}
                        </p>
                      </div>
                      {isActive && (
                        <Check className="w-3.5 h-3.5 text-indigo-400 shrink-0 mt-1" />
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
