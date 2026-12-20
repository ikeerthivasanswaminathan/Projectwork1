'use client';

import React from 'react';

export function MethodologyModule() {
  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">Research Methodology</h1>
        <p className="text-sm text-slate-400">
          Mathematical formulation, association diagnostics, and scope boundaries from the
          ForensiFuse IEEE paper.
        </p>
      </div>

      <Section title="1. Why Cross-Tool Evidence Can Be Dependent">
        Disk, memory, and event-log tools often observe the same underlying execution or echo shared
        indicator feeds. Treating three correlated observations as three independent facts inflates
        naive support counts.
      </Section>

      <Section title="2. Why Shared Paths & Hashes Cause Ambiguous Associations">
        A content hash identifies file content, not a single process execution. Similarly, reused
        image paths (e.g., temporary executables) can merge distinct process instances into a single
        connected component. Transitive path-or-hash union widens identity-ambiguous clusters
        without necessarily increasing cluster count.
      </Section>

      <Section title="3. Geometric Redundancy Discounting">
        <p className="mb-2">
          Within each (component, facet, polarity) group, observations are ranked by decreasing
          isolated strength ℓ_i (ties broken deterministically by source and reference):
        </p>
        <pre className="bg-slate-900 border border-slate-800 rounded p-3 font-mono text-xs text-cyan-300 overflow-x-auto">
          w_i = δ^(r_i),   E_f = Σ_G Σ_(i∈G) (w_i · p_i · ℓ_i)
        </pre>
        <p className="mt-2">
          At δ = 0.5, a group&apos;s total contribution is bounded by 2 · max(ℓ_i). Five
          unit-strength reports contribute 1 + 0.5 + 0.25 + 0.125 + 0.0625 = 1.9375.
        </p>
      </Section>

      <Section title="4. Conservative Mismatch Review & Optional Shrinkage">
        <pre className="bg-slate-900 border border-slate-800 rounded p-3 font-mono text-xs text-cyan-300 overflow-x-auto">
          ρ = min(ρ_max, Σ σ_k),   s_f = b + (1 - ρ) E_f
        </pre>
        <p className="mt-2">
          Severities are σ_hash = 0.4, σ_owner = 0.3, σ_timestamp = 0.2 (τ = 2 s UTC). Default
          reference configuration uses ρ_max = 0, b = 0.
        </p>
      </Section>

      <Section title="5. Probability Calibration & Non-Claims">
        <pre className="bg-slate-900 border border-slate-800 rounded p-3 font-mono text-xs text-cyan-300 overflow-x-auto">
          z_f = (s_f - μ) / max(v, 10^-8),   p̂_f = sigmoid(a · z_f + c)
        </pre>
        <p className="mt-2">
          Fitted exclusively on reserved calibration partitions using smoothed targets. Synthetic
          evaluation is strictly separate from real OTRF Sysmon telemetry and does not establish
          real-world forensic accuracy or probability of guilt.
        </p>
      </Section>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2 text-xs text-slate-300 leading-relaxed">
      <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
      <div>{children}</div>
    </div>
  );
}
