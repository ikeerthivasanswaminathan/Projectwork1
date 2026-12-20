'use client';

import React from 'react';
import { AlertTriangle, Info } from 'lucide-react';
import { FusionResult, MismatchFlag, MismatchStatus } from '@/types/forensifuse';

interface MismatchModuleProps {
  flags: MismatchFlag[];
  fusion: FusionResult | null;
  rhoMax: number;
  onChangeRhoMax: (rho: number) => void;
  onUpdateStatus: (flagId: string, status: MismatchStatus) => void;
}

export function MismatchModule({
  flags,
  fusion,
  rhoMax,
  onChangeRhoMax,
  onUpdateStatus,
}: MismatchModuleProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Mismatch Review</h1>
          <p className="text-sm text-slate-400">
            Conservative attribute comparator within compatible case/host contexts and object roles.
          </p>
        </div>

        <div className="flex items-center gap-3 bg-[#111827] border border-slate-800 px-3.5 py-2 rounded-md text-xs">
          <span className="text-slate-300">Shrinkage Cap ρ_max:</span>
          {[0, 0.25, 0.5].map((cap) => (
            <button
              key={cap}
              type="button"
              onClick={() => onChangeRhoMax(cap)}
              className={`px-2 py-1 rounded font-mono ${
                rhoMax === cap
                  ? 'bg-cyan-600 text-white'
                  : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              {cap}
            </button>
          ))}
        </div>
      </div>

      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 flex items-start gap-3 text-xs text-slate-300">
        <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-100">Research Integrity Note:</span> These
          flags are <span className="text-amber-300">candidate attribute inconsistencies</span>, not
          proven factual contradictions. Records with differing explicit instance keys are excluded
          from path-only mismatch comparisons.
        </div>
      </div>

      {fusion && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Applied Shrinkage ρ</div>
            <div className="text-xl font-mono font-semibold text-amber-300 mt-1">
              {fusion.rho_applied.toFixed(2)}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Unpenalized Net Score (Ef)</div>
            <div className="text-xl font-mono font-semibold text-slate-200 mt-1">
              {fusion.net_score.toFixed(4)}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Adjusted Score (sf)</div>
            <div className="text-xl font-mono font-semibold text-cyan-300 mt-1">
              {fusion.adjusted_net_score.toFixed(4)}
            </div>
          </div>
        </div>
      )}

      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center gap-2 text-sm font-medium text-slate-200">
          <AlertTriangle className="w-4 h-4 text-amber-400" /> Candidate Mismatch Flags ({flags.length})
        </div>
        {flags.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-400">
            No candidate attribute mismatches detected under conservative compatibility rules.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Records</th>
                  <th className="px-3 py-2">Attribute Values</th>
                  <th className="px-3 py-2">Review Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {flags.map((f) => (
                  <tr key={f.flag_id} className="hover:bg-slate-800/40">
                    <td className="px-3 py-2.5 font-mono uppercase text-amber-300">{f.type}</td>
                    <td className="px-3 py-2.5 font-mono text-slate-200">{f.severity.toFixed(1)}</td>
                    <td className="px-3 py-2.5 font-mono text-cyan-300">
                      {f.record_id_a} ↔ {f.record_id_b}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-300 max-w-xs truncate">
                      <div>A: {f.value_a}</div>
                      <div>B: {f.value_b}</div>
                    </td>
                    <td className="px-3 py-2.5">
                      <select
                        value={f.status}
                        onChange={(e) =>
                          onUpdateStatus(f.flag_id, e.target.value as MismatchStatus)
                        }
                        className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200"
                      >
                        <option value="pending">Pending review</option>
                        <option value="reviewed">Reviewed</option>
                        <option value="accepted">Accepted</option>
                        <option value="rejected">Rejected</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
