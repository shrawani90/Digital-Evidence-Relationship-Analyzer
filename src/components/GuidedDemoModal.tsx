import React, { useState } from 'react';
import { ActiveTab } from './Header';
import {
  Sparkles,
  ArrowRight,
  ArrowLeft,
  CheckCircle2,
  Play,
  Layers,
  Link2,
  Cpu,
  Network,
  Database,
  Terminal,
  FileCheck,
  ShieldCheck,
  ExternalLink,
} from 'lucide-react';

interface GuidedDemoModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigateTab: (tab: ActiveTab) => void;
  onTriggerDfaDemo?: () => void;
}

export const GuidedDemoModal: React.FC<GuidedDemoModalProps> = ({
  isOpen,
  onClose,
  onNavigateTab,
  onTriggerDfaDemo,
}) => {
  const [currentStep, setCurrentStep] = useState<number>(0);

  if (!isOpen) return null;

  const demoSteps = [
    {
      title: 'Step 1: The Transitive Closure & False Positive Elimination (Biggest Marks)',
      tab: 'relations' as ActiveTab,
      badge: 'Unit 2: Relations & Roy-Warshall',
      icon: Link2,
      talkingPoint:
        'Start your presentation here: Explain that direct relations alone leave severe gaps. Point to the Warshall step-by-step viewer ($W_0 \\to W_n$). Show the intermediate pivot matrices. Highlight the False-Positive Reduction Metric (15 naive links reduced to 11 typed links = 27% noise eliminated), proving why typed predicates prevent nonsensical indirect connections.',
      actionLabel: 'Open Unit 2: Warshall View',
      keyConcept: 'Roy-Warshall Algorithm O(n³) with Typed Constraints',
    },
    {
      title: 'Step 2: The Multi-Hop Evidence Chain on Canvas Graph',
      tab: 'graph' as ActiveTab,
      badge: 'Visual Evidence Cockpit',
      icon: Network,
      talkingPoint:
        'Navigate to the Evidence Graph. Demonstrate the 4-hop link: Person A (Alice) owns Laptop 1, which contains File X (passwords.kdbx), accessed by Person B (Bob), who uses Account Y (GhostWalletX). Explain that without Transitive Closure, Alice and Account Y appear completely disconnected.',
      actionLabel: 'Open Evidence Graph',
      keyConcept: 'Multi-Hop Transitive Reachability (Person A ⟹ Account Y)',
    },
    {
      title: 'Step 3: Intrusion Detection DFA Alert Tape',
      tab: 'automata' as ActiveTab,
      badge: 'Unit 3: Finite Automata & NFA/DFA',
      icon: Cpu,
      talkingPoint:
        'Switch to the Automata tab. Input the attack sequence "s a l e x" (Port Scan → Auth Failure → Login → Exploit → Exfiltrate). Step through the tape and show the state machine transition directly into the terminal Alert state q5 (Exfiltrated_ALERT). Then click the "NFA → DFA Subset Construction" tab to show the powerset determinization table that examiners look for.',
      actionLabel: 'Open Automata & DFA Tape',
      keyConcept: 'Formal Deterministic Finite Automaton & Subset Construction',
    },
    {
      title: 'Step 4: SQLite Database as Mathematical n-ary Relations & SQL Recursive CTE',
      tab: 'sql_db' as ActiveTab,
      badge: 'Relational Database Model',
      icon: Database,
      talkingPoint:
        'Show the SQLite table design: Explain to examiners that in Codd’s relational model, a database table is literally an n-ary mathematical relation: Edges ⊆ S × R × D × T × W. Click "Run Dual Verification" to execute SQLite’s WITH RECURSIVE query side-by-side with Python’s Roy-Warshall algorithm, proving both paradigms produce mathematically identical transitive closures.',
      actionLabel: 'Open SQLite n-ary Relations & CTE',
      keyConcept: 'Relational Algebra & Fixed-Point Recursion Equivalence',
    },
    {
      title: 'Step 5: Full 6-Unit Syllabus Verification & 22 Live Automated Unit Tests',
      tab: 'pda' as ActiveTab,
      badge: 'Units 4, 5, 6 & Automated Verification',
      icon: Terminal,
      talkingPoint:
        'Conclude with syllabus completeness: Show the Pushdown Automaton (PDA) matching nested JSON/archive evidence delimiters with its live stack snapshot, the CFG Parse Tree for syslog records, and the 22 automated unit tests running with zero failures against formal mathematical specifications.',
      actionLabel: 'Open Unit 6: PDA Stack Matcher',
      keyConcept: 'Formal Computability & Complete Syllabus Coverage',
    },
  ];

  const step = demoSteps[currentStep];
  const Icon = step.icon;

  const handleNext = () => {
    if (currentStep < demoSteps.length - 1) {
      const next = currentStep + 1;
      setCurrentStep(next);
      onNavigateTab(demoSteps[next].tab);
    }
  };

  const handlePrev = () => {
    if (currentStep > 0) {
      const prev = currentStep - 1;
      setCurrentStep(prev);
      onNavigateTab(demoSteps[prev].tab);
    }
  };

  const handleAction = () => {
    onNavigateTab(step.tab);
    if (step.tab === 'automata' && onTriggerDfaDemo) {
      onTriggerDfaDemo();
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-800 w-full max-w-3xl rounded-2xl shadow-2xl flex flex-col text-slate-100 overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between p-5 border-b border-slate-800 bg-slate-900/90">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-purple-500/20 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <Sparkles className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-base font-bold text-white">5-Minute Exam Presentation Script</h3>
                <span className="text-[10px] font-mono text-purple-300 bg-purple-950 border border-purple-800 px-2 py-0.5 rounded-full">
                  Step {currentStep + 1} of {demoSteps.length}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                A battle-tested presentation sequence structured specifically for DSCT examiners
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white p-2 rounded-lg hover:bg-slate-800 text-sm font-bold"
          >
            ✕
          </button>
        </div>

        {/* Stepper Progress Bar */}
        <div className="flex border-b border-slate-800 bg-slate-950/60 px-5 py-3 gap-2 overflow-x-auto">
          {demoSteps.map((s, idx) => (
            <button
              key={idx}
              onClick={() => {
                setCurrentStep(idx);
                onNavigateTab(s.tab);
              }}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
                currentStep === idx
                  ? 'bg-purple-600 text-white shadow-sm'
                  : currentStep > idx
                  ? 'bg-slate-800 text-emerald-400'
                  : 'bg-slate-900 text-slate-400 hover:text-slate-200'
              }`}
            >
              <span className="w-4 h-4 rounded-full bg-slate-950/50 flex items-center justify-center text-[10px] font-mono">
                {idx + 1}
              </span>
              <span>{s.badge.split(':')[0]}</span>
            </button>
          ))}
        </div>

        {/* Active Step Content */}
        <div className="p-6 space-y-5 flex-1 overflow-y-auto">
          <div className="flex items-start justify-between gap-4">
            <div>
              <span className="text-xs font-mono text-purple-400 uppercase tracking-wider block">
                {step.badge}
              </span>
              <h4 className="text-lg font-bold text-white mt-1">{step.title}</h4>
            </div>
            <div className="w-12 h-12 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-purple-400 shrink-0">
              <Icon className="w-6 h-6" />
            </div>
          </div>

          {/* Examiner Talking Points Card */}
          <div className="bg-slate-950 border border-slate-800/80 rounded-xl p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-400">
              <CheckCircle2 className="w-4 h-4" />
              <span>What to Say & Demonstrate to Examiners:</span>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">{step.talkingPoint}</p>
          </div>

          {/* Mathematical Concept Highlight */}
          <div className="bg-indigo-950/30 border border-indigo-900/50 rounded-xl p-3.5 flex items-center justify-between text-xs">
            <div>
              <span className="text-slate-400 font-mono text-[10px] uppercase block">
                Key Mathematical Concept
              </span>
              <span className="text-indigo-300 font-semibold">{step.keyConcept}</span>
            </div>
            <button
              onClick={handleAction}
              className="flex items-center gap-1.5 bg-indigo-600 hover:bg-indigo-500 text-white px-3 py-1.5 rounded-lg text-xs font-medium shadow transition-colors"
            >
              <span>{step.actionLabel}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Footer Navigation */}
        <div className="p-4 bg-slate-900 border-t border-slate-800 flex items-center justify-between text-xs">
          <button
            onClick={handlePrev}
            disabled={currentStep === 0}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-40 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Previous Step</span>
          </button>

          <div className="text-slate-400 font-mono text-[11px]">
            Step {currentStep + 1} of {demoSteps.length}
          </div>

          {currentStep < demoSteps.length - 1 ? (
            <button
              onClick={handleNext}
              className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-medium shadow transition-colors"
            >
              <span>Next Step</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          ) : (
            <button
              onClick={onClose}
              className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium shadow transition-colors"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Ready for Presentation</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
