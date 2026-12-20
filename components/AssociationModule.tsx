'use client';

import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import { Info } from 'lucide-react';
import { AssociationResult, AssociationRule } from '@/types/forensifuse';
import { PAPER_REFERENCE_OTRF_TABLE_I } from '@/data/sampleInvestigation';

interface AssociationModuleProps {
  results: Record<AssociationRule, AssociationResult> | null;
  activeRule: AssociationRule;
  caseSensitivePaths: boolean;
  onSelectRule: (rule: AssociationRule) => void;
  onToggleCaseSensitive: (val: boolean) => void;
}

export function AssociationModule({
  results,
  activeRule,
  caseSensitivePaths,
  onSelectRule,
  onToggleCaseSensitive,
}: AssociationModuleProps) {
  const active = results?.[activeRule];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Evidence Association Engine</h1>
          <p className="text-sm text-slate-400">
            Case-local, host-scoped connected components with mixed-GUID diagnostics.
          </p>
        </div>

        <label className="flex items-center gap-2 text-xs text-slate-300 bg-[#111827] border border-slate-800 px-3 py-2 rounded-md cursor-pointer">
          <input
            type="checkbox"
            checked={caseSensitivePaths}
            onChange={(e) => onToggleCaseSensitive(e.target.checked)}
            className="rounded border-slate-700 bg-slate-900 text-cyan-500"
          />
          Case-sensitive path normalization (POSIX)
        </label>
      </div>

      {/* Rule Switcher */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {results &&
          (Object.values(results) as AssociationResult[]).map((res) => {
            const isSelected = res.rule === activeRule;
            return (
              <button
                key={res.rule}
                type="button"
                onClick={() => onSelectRule(res.rule)}
                className={`text-left p-3.5 rounded-lg border transition-colors ${
                  isSelected
                    ? 'bg-cyan-500/10 border-cyan-500/40 text-slate-100'
                    : 'bg-[#111827] border-slate-800 text-slate-300 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-medium text-cyan-300">{res.rule_label}</div>
                <div className="mt-2 flex items-baseline justify-between font-mono">
                  <span className="text-lg font-semibold">{res.total_components}</span>
                  <span className="text-xs text-slate-400">
                    mixed: <span className="text-amber-300">{res.mixed_guid_components}</span>
                  </span>
                </div>
              </button>
            );
          })}
      </div>

      {/* Comparison Table */}
      {results && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-medium text-slate-200">
            Active Dataset — Four-Rule Association Comparison
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5">Rule</th>
                  <th className="px-4 py-2.5">Components</th>
                  <th className="px-4 py-2.5">Mixed-GUID</th>
                  <th className="px-4 py-2.5">Records in Mixed</th>
                  <th className="px-4 py-2.5">Without GUID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {Object.values(results).map((r) => (
                  <tr
                    key={r.rule}
                    className={r.rule === activeRule ? 'bg-cyan-500/5' : 'hover:bg-slate-800/40'}
                  >
                    <td className="px-4 py-2.5 font-sans text-slate-200">
                      {r.rule_label}
                      {r.is_control && (
                        <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                          Control (0 mixed by construction)
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{r.total_components}</td>
                    <td className="px-4 py-2.5 text-amber-300">{r.mixed_guid_components}</td>
                    <td className="px-4 py-2.5 text-slate-200">{r.records_in_mixed_guid}</td>
                    <td className="px-4 py-2.5 text-slate-400">{r.records_without_guid}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Size Distribution Chart */}
      {active && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <h3 className="text-sm font-medium text-slate-200 mb-3">
            Component Size Distribution ({active.rule_label})
          </h3>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={active.size_distribution}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="size" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              <Bar dataKey="count" name="Components" fill="#06b6d4" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Paper Reference Table I */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex items-start gap-2.5 text-xs text-slate-300">
          <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-slate-100">
              Paper Reference Results — OTRF Sysmon Benchmark (Table I):
            </span>{' '}
            Reported across 8 public OTRF laboratory captures (6,775 imported Sysmon events). Shown
            for reference only; not computed from your uploaded dataset.
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">Rule</th>
                <th className="px-3 py-2">Components</th>
                <th className="px-3 py-2">Mixed-GUID</th>
                <th className="px-3 py-2">Records in Mixed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
              {PAPER_REFERENCE_OTRF_TABLE_I.map((row) => (
                <tr key={row.rule}>
                  <td className="px-3 py-2 font-sans">{row.rule}</td>
                  <td className="px-3 py-2">{row.components.toLocaleString()}</td>
                  <td className="px-3 py-2">{row.mixed}</td>
                  <td className="px-3 py-2">{row.recordsInMixed.toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
