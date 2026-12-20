'use client';

import React from 'react';
import { FusionResult } from '@/types/forensifuse';

interface FusionModuleProps {
  fusion: FusionResult | null;
  delta: number;
  onChangeDelta: (delta: number) => void;
}

export function FusionModule({ fusion, delta, onChangeDelta }: FusionModuleProps) {
  const fiveReportSum =
    delta === 0
      ? 1
      : [0, 1, 2, 3, 4].reduce((acc, r) => acc + Math.pow(delta, r), 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Evidence Fusion Engine</h1>
          <p className="text-sm text-slate-400">
            Geometric redundancy discounting, baseline comparators, and explainable trace.
          </p>
        </div>

        <div className="flex items-center gap-3 bg-[#111827] border border-slate-800 px-3.5 py-2 rounded-md">
          <label className="text-xs text-slate-300">Discount δ:</label>
          <input
            type="range"
            min="0"
            max="1"
            step="0.05"
            value={delta}
            onChange={(e) => onChangeDelta(Number(e.target.value))}
            className="w-28 accent-cyan-400"
          />
          <span className="font-mono text-xs text-cyan-300 w-10 text-right">
            {delta.toFixed(2)}
          </span>
        </div>
      </div>

      {/* Supporting vs Refuting & Bounded Redundancy */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Supporting Total (E+)</div>
          <div className="text-xl font-mono font-semibold text-emerald-400 mt-1">
            +{fusion ? fusion.positive_total.toFixed(4) : '0.0000'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Refuting Total (E-)</div>
          <div className="text-xl font-mono font-semibold text-rose-400 mt-1">
            -{fusion ? fusion.negative_total.toFixed(4) : '0.0000'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Net Evidence Score (Ef)</div>
          <div className="text-xl font-mono font-semibold text-cyan-300 mt-1">
            {fusion ? fusion.net_score.toFixed(4) : '0.0000'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">5 Unit-Strength Reports</div>
          <div className="text-xl font-mono font-semibold text-blue-300 mt-1">
            {fiveReportSum.toFixed(4)}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            At δ=0.5, bounded at 1.9375
          </div>
        </div>
      </div>

      {/* Side-by-Side Comparators */}
      {fusion && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-medium text-slate-200">
            Side-by-Side Method Comparison
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5">Method</th>
                  <th className="px-4 py-2.5">Raw Score</th>
                  <th className="px-4 py-2.5">Adjusted Score</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {fusion.method_scores.map((m) => (
                  <tr key={m.method} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-sans text-slate-200">{m.label}</td>
                    <td className="px-4 py-2.5 text-cyan-300">
                      {m.implemented ? m.raw_score.toFixed(4) : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">
                      {m.implemented ? m.adjusted_score.toFixed(4) : '—'}
                    </td>
                    <td className="px-4 py-2.5 font-sans text-slate-400">
                      {m.implemented ? (
                        <span className="text-emerald-400">Implemented</span>
                      ) : (
                        <span className="text-amber-300">{m.notes}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Explainable Evidence Trace */}
      {fusion && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-medium text-slate-200">
            Explainable Evidence Trace ({fusion.trace.length} records)
          </div>
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2">Record</th>
                  <th className="px-3 py-2">Facet</th>
                  <th className="px-3 py-2">Source</th>
                  <th className="px-3 py-2">Rank r_i</th>
                  <th className="px-3 py-2">Weight w_i</th>
                  <th className="px-3 py-2">Strength ℓ_i</th>
                  <th className="px-3 py-2">Contribution</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {fusion.trace.slice(0, 60).map((t) => (
                  <tr key={t.record_id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2 text-cyan-300">{t.record_id}</td>
                    <td className="px-3 py-2 text-slate-200">{t.facet}</td>
                    <td className="px-3 py-2 text-slate-300">{t.source_channel}</td>
                    <td className="px-3 py-2 text-slate-400">{t.rank}</td>
                    <td className="px-3 py-2 text-slate-300">{t.weight.toFixed(4)}</td>
                    <td className="px-3 py-2 text-slate-300">{t.raw_strength.toFixed(3)}</td>
                    <td
                      className={`px-3 py-2 ${
                        t.weighted_contribution >= 0 ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {t.weighted_contribution >= 0 ? '+' : ''}
                      {t.weighted_contribution.toFixed(4)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
