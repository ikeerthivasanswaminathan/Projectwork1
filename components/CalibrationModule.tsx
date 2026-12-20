'use client';

import React, { useState } from 'react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
  BarChart,
  Bar,
} from 'recharts';
import { Play, Info } from 'lucide-react';
import { StressCondition, SyntheticEvaluationResult } from '@/types/forensifuse';
import { PAPER_REFERENCE_IID_TABLE_II } from '@/data/sampleInvestigation';

interface CalibrationModuleProps {
  evaluation: SyntheticEvaluationResult | null;
  onRunEvaluation: (seed: number, condition: StressCondition, nScenarios: number) => void;
  isRunning: boolean;
}

const CONDITIONS: { id: StressCondition; label: string }[] = [
  { id: 'iid', label: 'Generator A — IID' },
  { id: 'key_drop', label: 'Generator A — Key Drop (0.55)' },
  { id: 'shared_path', label: 'Generator A — Shared Path (0.75)' },
  { id: 'coupled_entities', label: 'Generator A — Coupled Entities' },
  { id: 'extreme_redundancy', label: 'Generator A — Extreme Redundancy (λ=24)' },
  { id: 'independent', label: 'Generator A — Independent (κ=0, λ=0)' },
  { id: 'generator_b', label: 'Generator B — Structurally Distinct' },
  { id: 'b_low_prevalence', label: 'Generator B — Low Prevalence (η-1.8)' },
  { id: 'b_high_prevalence', label: 'Generator B — High Prevalence (η+1.8)' },
];

export function CalibrationModule({
  evaluation,
  onRunEvaluation,
  isRunning,
}: CalibrationModuleProps) {
  const [seed, setSeed] = useState(100);
  const [condition, setCondition] = useState<StressCondition>('iid');
  const [nScenarios, setNScenarios] = useState(300);

  const geomRow = evaluation?.methods.find((m) => m.method.startsWith('Geometric'));
  const reliabilityData =
    geomRow?.bins
      .filter((b) => b.count > 0)
      .map((b) => ({
        bin: `${(b.lower * 100).toFixed(0)}-${(b.upper * 100).toFixed(0)}%`,
        pred: Number(b.mean_pred.toFixed(3)),
        obs: Number(b.mean_obs.toFixed(3)),
        count: b.count,
      })) ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Calibration &amp; Evaluation</h1>
          <p className="text-sm text-slate-400">
            60% development / 20% calibration / 20% test split with L2 logistic calibration.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={condition}
            onChange={(e) => setCondition(e.target.value as StressCondition)}
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-200"
          >
            {CONDITIONS.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </select>
          <input
            type="number"
            value={seed}
            onChange={(e) => setSeed(Number(e.target.value))}
            className="w-20 bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs font-mono text-slate-200"
            title="Random seed"
          />
          <input
            type="number"
            min={100}
            max={1500}
            step={50}
            value={nScenarios}
            onChange={(e) => setNScenarios(Number(e.target.value))}
            className="w-20 bg-slate-900 border border-slate-700 rounded px-2 py-1.5 text-xs font-mono text-slate-200"
            title="Scenarios"
          />
          <button
            type="button"
            disabled={isRunning}
            onClick={() => onRunEvaluation(seed, condition, nScenarios)}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {isRunning ? 'Running...' : 'Run Evaluation'}
          </button>
        </div>
      </div>

      {/* Disclaimer */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 flex items-start gap-3 text-xs text-slate-300">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-100">Synthetic Finding-Label Estimates:</span>{' '}
          These metrics evaluate synthetic generators A &amp; B. They do not establish real-world
          forensic accuracy, attack-detection performance, or probability of guilt.
        </div>
      </div>

      {evaluation && (
        <>
          <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-sm font-medium text-slate-200">
              <span>
                Test Partition Metrics ({evaluation.condition}, seed={evaluation.seed}, n=
                {evaluation.n_scenarios})
              </span>
              <span className="text-xs font-mono text-slate-400">
                dev={evaluation.dev_count} / cal={evaluation.cal_count} / test=
                {evaluation.test_count}
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-2.5">Method</th>
                    <th className="px-4 py-2.5">Brier ↓</th>
                    <th className="px-4 py-2.5">ECE ↓</th>
                    <th className="px-4 py-2.5">Log-loss ↓</th>
                    <th className="px-4 py-2.5">Raw AUC ↑</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {evaluation.methods.map((m) => (
                    <tr key={m.method} className="hover:bg-slate-800/40">
                      <td className="px-4 py-2.5 font-sans text-slate-200">{m.method}</td>
                      <td className="px-4 py-2.5 text-cyan-300">{m.brier.toFixed(4)}</td>
                      <td className="px-4 py-2.5 text-slate-200">{m.ece.toFixed(4)}</td>
                      <td className="px-4 py-2.5 text-slate-200">{m.log_loss.toFixed(4)}</td>
                      <td className="px-4 py-2.5 text-emerald-400">{m.roc_auc.toFixed(4)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
              <h3 className="text-sm font-medium text-slate-200 mb-3">
                Reliability Diagram — Geometric (0.5)
              </h3>
              <ResponsiveContainer width="100%" height={230}>
                <LineChart data={reliabilityData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bin" stroke="#94a3b8" fontSize={11} />
                  <YAxis domain={[0, 1]} stroke="#94a3b8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <ReferenceLine y={0.5} stroke="#334155" strokeDasharray="3 3" />
                  <Line type="monotone" dataKey="pred" name="Mean Pred" stroke="#06b6d4" strokeWidth={2} />
                  <Line type="monotone" dataKey="obs" name="Observed Freq" stroke="#10b981" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
              <h3 className="text-sm font-medium text-slate-200 mb-3">
                Reliability Bin Counts
              </h3>
              <ResponsiveContainer width="100%" height={230}>
                <BarChart data={reliabilityData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bin" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Bar dataKey="count" name="Scenarios in Bin" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </>
      )}

      {/* Paper Reference Table II */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="text-xs text-slate-300">
          <span className="font-semibold text-slate-100">
            Paper Reference Results — Generator A IID (Table II):
          </span>{' '}
          Mean ± SD across 20 dataset seeds (6,000 scenarios each). Displayed for reference only.
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">Method</th>
                <th className="px-3 py-2">Brier</th>
                <th className="px-3 py-2">ECE</th>
                <th className="px-3 py-2">Log-loss</th>
                <th className="px-3 py-2">Raw AUC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
              {PAPER_REFERENCE_IID_TABLE_II.map((row) => (
                <tr key={row.method}>
                  <td className="px-3 py-2 font-sans">{row.method}</td>
                  <td className="px-3 py-2">{row.brier}</td>
                  <td className="px-3 py-2">{row.ece}</td>
                  <td className="px-3 py-2">{row.logLoss}</td>
                  <td className="px-3 py-2">{row.auc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
