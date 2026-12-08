import React from 'react';
import {
  AlertTriangle,
  Lightbulb,
  Cpu,
  Layers,
  Clock,
  Database,
  Shield,
  ArrowRight,
  TrendingUp,
  FileCode,
} from 'lucide-react';

interface LimitationsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const LimitationsModal: React.FC<LimitationsModalProps> = ({ isOpen, onClose }) => {
  if (!isOpen) return null;

  const limitations = [
    {
      title: '1. O(n³) Warshall Complexity & Memory Scaling',
      problem:
        'Roy-Warshall operates on dense Boolean adjacency matrices requiring O(n³) operations and O(n²) space. While sub-millisecond for n ≤ 500 forensic nodes, it becomes intractable for enterprise SIEM networks with millions of telemetry records.',
      remedy:
        'Future architecture would transition large-scale graphs to sparse adjacency lists and distributed graph engines (Neo4j with Cypher queries or Apache TinkerPop/Gremlin). For local analysis, SQLite recursive CTEs provide a bridge.',
      tag: 'Algorithmic Complexity',
      tagColor: 'text-amber-400 bg-amber-950/70 border-amber-800',
    },
    {
      title: '2. Static Snapshot vs. Streaming Temporal Forensics',
      problem:
        'The current discrete engine evaluates a static post-incident capture. In live active incidents, new events arrive continuously, and relationships can change or expire (temporal validity windows).',
      remedy:
        'Implementation of Incremental Transitive Closure algorithms (such as the Ramalingam-Reps bounded dynamic graph algorithm) that update reachable components in O(ΔE) time upon inserting or retracting relations without full re-computation.',
      tag: 'Dynamic Systems',
      tagColor: 'text-cyan-400 bg-cyan-950/70 border-cyan-800',
    },
    {
      title: '3. Crisp Boolean Reachability vs. Fuzzy/Probabilistic Confidence',
      problem:
        'Boolean matrices only record binary states (0 = absent, 1 = present). In cyber forensics, links often carry varying forensic confidence weights (e.g. 0.95 file hash match vs. 0.40 circumstantial IP beacon).',
      remedy:
        'Extending Boolean Matrix Composition M_R ⊙ M_S to Fuzzy Relation Composition using max-min products (t-norms), and propagating probabilistic Bayesian belief scores across multi-hop inference paths.',
      tag: 'Mathematical Modeling',
      tagColor: 'text-purple-400 bg-purple-950/70 border-purple-800',
    },
    {
      title: '4. Cryptographic Proofs & Tamper-Evident Provenance',
      problem:
        'Legal chain of custody in court requires mathematical certainty that log evidence was not altered between seizure and correlation.',
      remedy:
        'Integrating Merkle DAGs (Directed Acyclic Graphs) and zero-knowledge validity proofs (ZK-SNARKs) so an investigator can prove transitive guilt without exposing sensitive unrelated corporate data to third parties.',
      tag: 'Cryptographic Forensics',
      tagColor: 'text-emerald-400 bg-emerald-950/70 border-emerald-800',
    },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-800 w-full max-w-4xl max-h-[90vh] rounded-2xl shadow-2xl flex flex-col text-slate-100 overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between p-5 border-b border-slate-800 bg-slate-900/90">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-amber-500/20 border border-amber-500/30 flex items-center justify-center text-amber-400">
              <Lightbulb className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-base font-bold text-white">System Limitations & Future Work</h3>
                <span className="text-[10px] font-mono text-amber-300 bg-amber-950 border border-amber-800 px-2 py-0.5 rounded-full">
                  Examiner Defense Slide
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Critical academic evaluation of theoretical boundaries and future engineering directions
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

        {/* Evaluation Banner */}
        <div className="bg-slate-950/80 p-4 border-b border-slate-800 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>Examiner Insight:</strong> Demonstrating awareness of algorithmic bottlenecks (O(n³) cubic scaling)
              and proposing concrete architectural roadmaps proves deep conceptual mastery.
            </span>
          </div>
        </div>

        {/* Content Cards */}
        <div className="p-6 space-y-4 flex-1 overflow-y-auto">
          {limitations.map((item, idx) => (
            <div
              key={idx}
              className="bg-slate-950/60 border border-slate-800 rounded-xl p-4 space-y-3 hover:border-slate-700 transition-colors"
            >
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-bold text-white">{item.title}</h4>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${item.tagColor}`}>
                  {item.tag}
                </span>
              </div>

              <div className="text-xs text-slate-300 space-y-2">
                <div>
                  <span className="text-rose-400 font-semibold uppercase text-[10px] tracking-wide block">
                    Current Boundary:
                  </span>
                  <p className="leading-relaxed mt-0.5">{item.problem}</p>
                </div>

                <div>
                  <span className="text-emerald-400 font-semibold uppercase text-[10px] tracking-wide block">
                    Future Work Solution:
                  </span>
                  <p className="leading-relaxed mt-0.5 text-slate-400">{item.remedy}</p>
                </div>
              </div>
            </div>
          ))}
        </div>

        {/* Footer */}
        <div className="p-4 bg-slate-900 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
          <span>Prepared for DSCT Viva & Project Defense</span>
          <button
            onClick={onClose}
            className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-4 py-1.5 rounded-lg font-medium transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
