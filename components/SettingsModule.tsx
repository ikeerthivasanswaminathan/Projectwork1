'use client';

import React from 'react';
import {
  Save,
  RotateCcw,
  Trash2,
  Download,
  RefreshCw,
  Sliders,
  Database,
  FileText,
  Cpu,
  FolderCog,
} from 'lucide-react';
import {
  AppSettings,
  AssociationRule,
  InvestigationState,
  StressCondition,
} from '@/types/forensifuse';

interface SettingsModuleProps {
  state: InvestigationState;
  settings: AppSettings;
  delta: number;
  rhoMax: number;
  isAnalyzing: boolean;
  lastEngineUsed: string;
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onUpdateMeta: (patch: { investigation_id?: string; title?: string }) => void;
  onSelectRule: (rule: AssociationRule) => void;
  onToggleCaseSensitive: (val: boolean) => void;
  onChangeDelta: (delta: number) => void;
  onChangeRhoMax: (rho: number) => void;
  onRerunAnalysis: () => void;
  onClearSavedSession: () => void;
  onResetSample: () => void;
  onResetEmpty: () => void;
  onExportFullState: () => void;
}

const RULES: { id: AssociationRule; label: string }[] = [
  { id: 'transitive_path_hash', label: 'Transitive Path + Hash Union' },
  { id: 'image_path', label: 'Image-Path Grouping' },
  { id: 'content_hash', label: 'Content-Hash Grouping' },
  { id: 'actor_guid', label: 'Actor Process GUID (Control)' },
];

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

export function SettingsModule({
  state,
  settings,
  delta,
  rhoMax,
  isAnalyzing,
  lastEngineUsed,
  onUpdateSettings,
  onUpdateMeta,
  onSelectRule,
  onToggleCaseSensitive,
  onChangeDelta,
  onChangeRhoMax,
  onRerunAnalysis,
  onClearSavedSession,
  onResetSample,
  onResetEmpty,
  onExportFullState,
}: SettingsModuleProps) {
  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Settings</h1>
          <p className="text-sm text-slate-400">
            Configure active investigation metadata, analysis engine parameters, persistence, and
            export defaults.
          </p>
        </div>

        <button
          type="button"
          onClick={onRerunAnalysis}
          disabled={isAnalyzing}
          className="px-3 py-2 text-xs font-medium rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white flex items-center gap-2 self-start"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
          {isAnalyzing ? 'Recomputing...' : 'Re-run Pipeline'}
        </button>
      </div>

      {/* Investigation Metadata */}
      <SectionCard icon={FolderCog} title="Investigation Profile">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <label className="space-y-1.5">
            <span className="text-slate-300">Investigation ID</span>
            <input
              type="text"
              value={state.investigation_id}
              onChange={(e) => onUpdateMeta({ investigation_id: e.target.value })}
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-slate-300">Investigation Title</span>
            <input
              type="text"
              value={state.title}
              onChange={(e) => onUpdateMeta({ title: e.target.value })}
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
        </div>
        <div className="flex flex-wrap gap-4 text-[11px] text-slate-400 pt-1">
          <span>
            Dataset: <span className="font-mono text-slate-200">{state.dataset_type}</span>
          </span>
          <span>
            Records: <span className="font-mono text-slate-200">{state.records.length}</span>
          </span>
          <span>
            Last engine run: <span className="font-mono text-cyan-300">{lastEngineUsed}</span>
          </span>
        </div>
      </SectionCard>

      {/* Association & Fusion Parameters */}
      <SectionCard icon={Sliders} title="Association, Fusion & Mismatch Parameters">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-xs">
          <label className="space-y-1.5">
            <span className="text-slate-300">Active Association Rule</span>
            <select
              value={state.active_rule}
              onChange={(e) => onSelectRule(e.target.value as AssociationRule)}
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {RULES.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>

          <label className="flex items-start gap-3 bg-slate-900/70 border border-slate-800 rounded-md p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={state.case_sensitive_paths}
              onChange={(e) => onToggleCaseSensitive(e.target.checked)}
              className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>
              <span className="block font-medium text-slate-200">
                Case-sensitive paths (POSIX)
              </span>
              <span className="text-[11px] text-slate-400">
                Distinguishes uppercase/lowercase path characters during grouping and mismatch
                checks.
              </span>
            </span>
          </label>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-slate-300">Redundancy Discount Factor (δ)</span>
              <span className="font-mono text-cyan-300">{delta.toFixed(2)}</span>
            </div>
            <input
              type="range"
              min="0"
              max="1"
              step="0.05"
              value={delta}
              onChange={(e) => onChangeDelta(Number(e.target.value))}
              className="w-full accent-cyan-400"
            />
            <div className="flex justify-between text-[10px] text-slate-500">
              <span>0.00 (max only)</span>
              <span>0.50 (default)</span>
              <span>1.00 (no discount)</span>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-slate-300">Mismatch Shrinkage Cap (ρ_max)</span>
              <span className="font-mono text-amber-300">{rhoMax.toFixed(2)}</span>
            </div>
            <input
              type="range"
              min="0"
              max="1"
              step="0.05"
              value={rhoMax}
              onChange={(e) => onChangeRhoMax(Number(e.target.value))}
              className="w-full accent-amber-400"
            />
            <div className="flex gap-2">
              {[0, 0.25, 0.5, 1].map((cap) => (
                <button
                  key={cap}
                  type="button"
                  onClick={() => onChangeRhoMax(cap)}
                  className={`px-2 py-0.5 rounded font-mono text-[11px] ${
                    rhoMax === cap
                      ? 'bg-amber-600 text-white'
                      : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  {cap}
                </button>
              ))}
            </div>
          </div>

          <label className="space-y-1.5">
            <span className="text-slate-300">Score Bias Offset (b)</span>
            <input
              type="number"
              min="-5"
              max="5"
              step="0.1"
              value={settings.biasB}
              onChange={(e) => {
                const v = Number(e.target.value);
                if (Number.isFinite(v)) onUpdateSettings({ biasB: v });
              }}
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
            <span className="block text-[11px] text-slate-500">
              Applied in s_f = b + (1 − ρ) · E_f. Default is 0.
            </span>
          </label>
        </div>
      </SectionCard>

      {/* Execution & Persistence */}
      <SectionCard icon={Cpu} title="Execution Engine & Storage">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-2">
            <span className="text-slate-300 block">Analysis Execution Mode</span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => onUpdateSettings({ analysisMode: 'client' })}
                className={`flex-1 px-3 py-2 rounded-md border text-left transition-colors ${
                  settings.analysisMode === 'client'
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="font-medium">Client-side (Local TS)</div>
                <div className="text-[10px] opacity-80">Instant in-browser recomputation</div>
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ analysisMode: 'api' })}
                className={`flex-1 px-3 py-2 rounded-md border text-left transition-colors ${
                  settings.analysisMode === 'api'
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                <div className="font-medium">Server API Route</div>
                <div className="text-[10px] opacity-80">Calls POST /api/analyze</div>
              </button>
            </div>
          </div>

          <label className="flex items-start gap-3 bg-slate-900/70 border border-slate-800 rounded-md p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.persistSession}
              onChange={(e) => onUpdateSettings({ persistSession: e.target.checked })}
              className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>
              <span className="flex items-center gap-1.5 font-medium text-slate-200">
                <Save className="w-3.5 h-3.5 text-cyan-400" />
                Save &amp; restore session on reload
              </span>
              <span className="text-[11px] text-slate-400">
                Stores your active investigation and settings in browser sessionStorage.
              </span>
            </span>
          </label>
        </div>

        <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
          <button
            type="button"
            onClick={onExportFullState}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" /> Export Full State (.json)
          </button>
          <button
            type="button"
            onClick={onClearSavedSession}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <Trash2 className="w-3.5 h-3.5 text-amber-400" /> Clear Saved Session
          </button>
          <button
            type="button"
            onClick={onResetSample}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <Database className="w-3.5 h-3.5 text-blue-400" /> Reset to Sample Data
          </button>
          <button
            type="button"
            onClick={onResetEmpty}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-rose-950/40 hover:bg-rose-950/70 text-rose-300 border border-rose-900/60 flex items-center gap-1.5"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Start Empty Investigation
          </button>
        </div>
      </SectionCard>

      {/* Synthetic Evaluation Defaults */}
      <SectionCard icon={Database} title="Calibration & Synthetic Evaluation Defaults">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <label className="space-y-1.5">
            <span className="text-slate-300">Default Condition</span>
            <select
              value={settings.defaultCondition}
              onChange={(e) =>
                onUpdateSettings({ defaultCondition: e.target.value as StressCondition })
              }
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {CONDITIONS.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1.5">
            <span className="text-slate-300">Default Seed</span>
            <input
              type="number"
              value={settings.defaultSeed}
              onChange={(e) => onUpdateSettings({ defaultSeed: Number(e.target.value) || 0 })}
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-slate-300">Default Scenarios (50–2000)</span>
            <input
              type="number"
              min={50}
              max={2000}
              step={50}
              value={settings.defaultScenarios}
              onChange={(e) =>
                onUpdateSettings({
                  defaultScenarios: Math.min(2000, Math.max(50, Number(e.target.value) || 300)),
                })
              }
              className="w-full bg-slate-900 border border-slate-700 rounded px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
        </div>
      </SectionCard>

      {/* Report Export Options */}
      <SectionCard icon={FileText} title="PDF Report Export Options">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <label className="flex items-start gap-3 bg-slate-900/70 border border-slate-800 rounded-md p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.includeMismatchesInPdf}
              onChange={(e) => onUpdateSettings({ includeMismatchesInPdf: e.target.checked })}
              className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>
              <span className="block font-medium text-slate-200">Include Mismatch Flags</span>
              <span className="text-[11px] text-slate-400">
                Adds detected attribute mismatch entries and review statuses to exported PDFs.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-3 bg-slate-900/70 border border-slate-800 rounded-md p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.includeTraceInPdf}
              onChange={(e) => onUpdateSettings({ includeTraceInPdf: e.target.checked })}
              className="mt-0.5 rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>
              <span className="block font-medium text-slate-200">Include Evidence Trace</span>
              <span className="text-[11px] text-slate-400">
                Adds per-record rank, discount weight, and weighted contribution rows to exported
                PDFs.
              </span>
            </span>
          </label>
        </div>
      </SectionCard>
    </div>
  );
}

function SectionCard({
  icon: Icon,
  title,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-4">
      <div className="flex items-center gap-2 text-sm font-medium text-slate-100 border-b border-slate-800 pb-2.5">
        <Icon className="w-4 h-4 text-cyan-400" />
        {title}
      </div>
      {children}
    </section>
  );
}
