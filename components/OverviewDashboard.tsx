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
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts';
import {
  Database,
  Network,
  AlertTriangle,
  Layers,
  Activity,
  RotateCcw,
  Play,
  FileText,
  Sparkles,
} from 'lucide-react';
import { InvestigationState } from '@/types/forensifuse';
import { NavSection } from './Sidebar';

interface OverviewDashboardProps {
  state: InvestigationState;
  onLoadSample: () => void;
  onReset: () => void;
  onRunAssociation: () => void;
  onRunFusion: () => void;
  onRunMismatch: () => void;
  onRunSynthetic: () => void;
  onNavigate: (section: NavSection) => void;
}

const COLORS = ['#06b6d4', '#3b82f6', '#8b5cf6', '#10b981', '#f59e0b'];

export function OverviewDashboard({
  state,
  onLoadSample,
  onReset,
  onRunAssociation,
  onRunFusion,
  onRunMismatch,
  onRunSynthetic,
  onNavigate,
}: OverviewDashboardProps) {
  const activeAssoc = state.association_results?.[state.active_rule];
  const uniqueSources = new Set(state.records.map((r) => r.source_channel)).size;

  const sourceCounts = Object.entries(
    state.records.reduce<Record<string, number>>((acc, r) => {
      acc[r.source_channel] = (acc[r.source_channel] ?? 0) + 1;
      return acc;
    }, {})
  ).map(([name, count]) => ({ name, count }));

  const facetCounts = Object.entries(
    state.records.reduce<Record<string, number>>((acc, r) => {
      acc[r.facet] = (acc[r.facet] ?? 0) + 1;
      return acc;
    }, {})
  ).map(([name, count]) => ({ name, count }));

  const assocComparison = state.association_results
    ? Object.values(state.association_results).map((res) => ({
        rule: res.rule_label.replace(' Grouping', '').replace(' (Control)', ''),
        components: res.total_components,
        mixedRecords: res.records_in_mixed_guid,
      }))
    : [];

  const supportVsRefute = state.fusion_result
    ? [
        { name: 'Supporting (E+)', value: Number(state.fusion_result.positive_total.toFixed(4)) },
        { name: 'Refuting (E-)', value: Number(state.fusion_result.negative_total.toFixed(4)) },
      ]
    : [];

  const methodScoresData = state.fusion_result
    ? state.fusion_result.method_scores
        .filter((m) => m.implemented)
        .map((m) => ({
          method: m.label.split(' (')[0],
          score: Number(m.raw_score.toFixed(3)),
        }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Investigation Overview</h1>
          <p className="text-sm text-slate-400">
            Active Case: <span className="font-mono text-cyan-300">{state.investigation_id}</span> ·{' '}
            Dataset: <span className="text-slate-200">{state.dataset_type}</span>
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={onLoadSample}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <Database className="w-3.5 h-3.5 text-cyan-400" /> Load Sample
          </button>
          <button
            type="button"
            onClick={onRunSynthetic}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <Sparkles className="w-3.5 h-3.5 text-blue-400" /> Generate Synthetic
          </button>
          <button
            type="button"
            onClick={onRunAssociation}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/30 flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> Run Association
          </button>
          <button
            type="button"
            onClick={onRunFusion}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 border border-blue-500/30 flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> Run Fusion
          </button>
          <button
            type="button"
            onClick={onRunMismatch}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-amber-600/20 hover:bg-amber-600/30 text-amber-300 border border-amber-500/30 flex items-center gap-1.5"
          >
            <AlertTriangle className="w-3.5 h-3.5" /> Mismatch Audit
          </button>
          <button
            type="button"
            onClick={() => onNavigate('reports')}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <FileText className="w-3.5 h-3.5 text-emerald-400" /> Report
          </button>
          <button
            type="button"
            onClick={onReset}
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 hover:bg-slate-800 text-slate-400 border border-slate-800 flex items-center gap-1.5"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Reset
          </button>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
        <KpiCard label="Evidence Records" value={state.records.length} icon={Database} />
        <KpiCard
          label="Evidence Groups"
          value={activeAssoc?.total_components ?? 0}
          icon={Layers}
        />
        <KpiCard
          label="Mixed-GUID Comps"
          value={activeAssoc?.mixed_guid_components ?? 0}
          icon={Network}
          highlight={Boolean(activeAssoc && activeAssoc.mixed_guid_components > 0)}
        />
        <KpiCard
          label="Records in Mixed"
          value={activeAssoc?.records_in_mixed_guid ?? 0}
          icon={Network}
        />
        <KpiCard label="Evidence Sources" value={uniqueSources} icon={Activity} />
        <KpiCard
          label="Mismatch Flags"
          value={state.mismatch_flags.length}
          icon={AlertTriangle}
          highlight={state.mismatch_flags.length > 0}
        />
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-3.5 flex flex-col justify-between">
          <span className="text-[11px] uppercase tracking-wider text-slate-400">Status</span>
          <span className="text-sm font-semibold text-cyan-300 capitalize mt-1">
            {state.status.replace('_', ' ')}
          </span>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ChartCard title="Evidence Distribution by Source">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={sourceCounts}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Evidence Distribution by Facet">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={facetCounts}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Association Rule Comparison (Components vs Mixed-GUID Records)">
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={assocComparison}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="rule" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              <Legend />
              <Bar dataKey="components" name="Components" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              <Bar
                dataKey="mixedRecords"
                name="Records in Mixed-GUID"
                fill="#f59e0b"
                radius={[4, 4, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Supporting (E+) vs Refuting (E-) Evidence">
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie
                data={supportVsRefute}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="50%"
                outerRadius={75}
                label
              >
                {supportVsRefute.map((_, idx) => (
                  <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      <ChartCard title="Fusion Method Raw Score Comparison">
        <ResponsiveContainer width="100%" height={220}>
          <BarChart data={methodScoresData}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis dataKey="method" stroke="#94a3b8" fontSize={11} />
            <YAxis stroke="#94a3b8" fontSize={12} />
            <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
            <Bar dataKey="score" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </ChartCard>
    </div>
  );
}

function KpiCard({
  label,
  value,
  icon: Icon,
  highlight = false,
}: {
  label: string;
  value: number;
  icon: React.ComponentType<{ className?: string }>;
  highlight?: boolean;
}) {
  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-3.5 flex flex-col justify-between">
      <div className="flex items-center justify-between text-slate-400">
        <span className="text-[11px] uppercase tracking-wider">{label}</span>
        <Icon className={`w-3.5 h-3.5 ${highlight ? 'text-amber-400' : 'text-cyan-400'}`} />
      </div>
      <div className={`text-xl font-semibold font-mono mt-1 ${highlight ? 'text-amber-300' : 'text-slate-100'}`}>
        {value}
      </div>
    </div>
  );
}

function ChartCard({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
      <h3 className="text-sm font-medium text-slate-200 mb-3">{title}</h3>
      {children}
    </div>
  );
}
