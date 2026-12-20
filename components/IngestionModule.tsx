'use client';

import React, { useState } from 'react';
import { Upload, Download, Plus, FileCode2, Info, CheckCircle2, ArrowRight } from 'lucide-react';
import {
  AssociationResult,
  EvidenceRecord,
  Facet,
  FusionResult,
  IngestionSummary,
  MismatchFlag,
  Polarity,
} from '@/types/forensifuse';
import { parseEvidenceText, parseSysmonJsonl } from '@/lib/parsers/evidenceParser';
import { NavSection } from './Sidebar';

interface IngestionModuleProps {
  records: EvidenceRecord[];
  summary: IngestionSummary | null;
  association: AssociationResult | null;
  fusion: FusionResult | null;
  mismatchFlags: MismatchFlag[];
  onIngest: (
    records: EvidenceRecord[],
    summary: IngestionSummary,
    datasetType: 'uploaded' | 'sysmon_audit'
  ) => void;
  onNavigate: (section: NavSection) => void;
}

export function IngestionModule({
  records,
  summary,
  association,
  fusion,
  mismatchFlags,
  onIngest,
  onNavigate,
}: IngestionModuleProps) {
  const [manualForm, setManualForm] = useState({
    case_id: 'case-manual-01',
    host_id: 'WS-01',
    source_channel: 'disk',
    source_reference: 'manual_obs_1',
    image_path: 'C:\\Windows\\Temp\\sample.exe',
    content_hash: '',
    hash_algorithm: 'sha256',
    actor_process_guid: '',
    facet: 'IOC' as Facet,
    polarity: 1 as Polarity,
    strength: 1.0,
  });

  const handleFileUpload = async (
    e: React.ChangeEvent<HTMLInputElement>,
    mode: 'standard' | 'sysmon'
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    if (mode === 'sysmon') {
      const res = parseSysmonJsonl(text, file.name);
      onIngest(res.records, res.summary, 'sysmon_audit');
      return;
    }
    const ext = file.name.split('.').pop()?.toLowerCase();
    const format = ext === 'csv' ? 'csv' : ext === 'jsonl' ? 'jsonl' : 'json';
    const res = parseEvidenceText(text, file.name, format);
    onIngest(res.records, res.summary, 'uploaded');
  };

  const handleAddManual = (e: React.FormEvent) => {
    e.preventDefault();
    const newRec: EvidenceRecord = {
      record_id: `manual-${records.length + 1}`,
      case_id: manualForm.case_id,
      host_id: manualForm.host_id,
      source_channel: manualForm.source_channel,
      source_reference: manualForm.source_reference,
      actor_process_guid: manualForm.actor_process_guid || null,
      image_path: manualForm.image_path || null,
      content_hash: manualForm.content_hash || null,
      hash_algorithm: manualForm.content_hash ? manualForm.hash_algorithm : null,
      instance_key: manualForm.actor_process_guid || null,
      object_role: 'process',
      facet: manualForm.facet,
      polarity: manualForm.polarity,
      strength: Number(manualForm.strength) || 0,
      timestamp: new Date().toISOString(),
      timezone: 'UTC',
      owner: null,
      event_kind: 'manual_entry',
    };
    const updated = [...records, newRec];
    onIngest(
      updated,
      {
        filename: 'manual-entry',
        format: 'manual',
        totalParsed: updated.length,
        validRecords: updated.length,
        invalidRecords: 0,
        missingFields: {},
        errors: [],
        timestamp: new Date().toISOString(),
      },
      'uploaded'
    );
  };

  const downloadNormalized = () => {
    const blob = new Blob([JSON.stringify(records, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'forensifuse-normalized-records.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Evidence Ingestion</h1>
          <p className="text-sm text-slate-400">
            Normalize JSON, JSONL, CSV, manual observations, or public flat Sysmon JSONL exports.
          </p>
        </div>
        <button
          type="button"
          onClick={downloadNormalized}
          className="px-3 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-2 self-start"
        >
          <Download className="w-4 h-4 text-cyan-400" /> Download Normalized JSON
        </button>
      </div>

      {/* Uploaders */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
            <Upload className="w-4 h-4 text-cyan-400" /> Standard Schema Upload (JSON / JSONL / CSV)
          </div>
          <p className="text-xs text-slate-400">
            Expects common evidence schema fields (record_id, case_id, host_id, source_channel,
            facet, polarity, strength, etc.).
          </p>
          <input
            type="file"
            accept=".json,.jsonl,.csv"
            onChange={(e) => handleFileUpload(e, 'standard')}
            className="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border file:border-slate-700 file:text-xs file:font-medium file:bg-slate-800 file:text-cyan-300 hover:file:bg-slate-700"
          />
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
            <FileCode2 className="w-4 h-4 text-blue-400" /> Public Flat Sysmon JSONL Adapter
          </div>
          <p className="text-xs text-slate-400">
            Separate audit-only adapter for OTRF-style flat Sysmon JSONL exports. Maps ProcessGuid,
            Image, Hashes, UtcTime, and User for association diagnostics only.
          </p>
          <input
            type="file"
            accept=".jsonl,.json"
            onChange={(e) => handleFileUpload(e, 'sysmon')}
            className="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border file:border-slate-700 file:text-xs file:font-medium file:bg-slate-800 file:text-blue-300 hover:file:bg-slate-700"
          />
        </div>
      </div>

      {/* Future Integrations Notice */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 flex items-start gap-3 text-xs text-slate-300">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-200">Future Integrations:</span> Native
          Autopsy and Volatility 3 binary/database importers remain proposed future integrations and
          are not claimed as validated native parsers in this release.
        </div>
      </div>

      {/* Validation Summary */}
      {summary && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2">
          <h3 className="text-sm font-medium text-slate-200">Ingestion Validation Summary</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div>
              <span className="text-slate-400">Filename:</span>{' '}
              <span className="font-mono text-slate-200">{summary.filename}</span>
            </div>
            <div>
              <span className="text-slate-400">Total Parsed:</span>{' '}
              <span className="font-mono text-slate-200">{summary.totalParsed}</span>
            </div>
            <div>
              <span className="text-slate-400">Valid:</span>{' '}
              <span className="font-mono text-emerald-400">{summary.validRecords}</span>
            </div>
            <div>
              <span className="text-slate-400">Invalid:</span>{' '}
              <span className="font-mono text-amber-400">{summary.invalidRecords}</span>
            </div>
          </div>
          {summary.errors.length > 0 && (
            <div className="mt-2 p-2 rounded bg-rose-950/30 border border-rose-900/50 text-xs text-rose-300 max-h-28 overflow-y-auto font-mono">
              {summary.errors.map((err, i) => (
                <div key={i}>{err}</div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Dynamic File Check Output */}
      {summary && association && fusion && (
        <div className="bg-[#111827] border border-cyan-500/30 rounded-lg p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium text-cyan-300">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              Dynamic Check Output — {summary.filename}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onNavigate('association')}
                className="px-2.5 py-1 text-xs rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1"
              >
                Association <ArrowRight className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('fusion')}
                className="px-2.5 py-1 text-xs rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1"
              >
                Fusion <ArrowRight className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('mismatch')}
                className="px-2.5 py-1 text-xs rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1"
              >
                Mismatch <ArrowRight className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('reports')}
                className="px-2.5 py-1 text-xs rounded bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/30 flex items-center gap-1"
              >
                Report <ArrowRight className="w-3 h-3" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div className="bg-slate-900/70 border border-slate-800 rounded p-3">
              <div className="text-slate-400">Connected Components</div>
              <div className="text-base font-mono font-semibold text-slate-100 mt-0.5">
                {association.total_components}
              </div>
              <div className="text-[11px] text-amber-300 font-mono">
                {association.mixed_guid_components} mixed-GUID ({association.records_in_mixed_guid} recs)
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded p-3">
              <div className="text-slate-400">Supporting / Refuting</div>
              <div className="text-base font-mono font-semibold text-slate-100 mt-0.5">
                <span className="text-emerald-400">+{fusion.positive_total.toFixed(3)}</span> /{' '}
                <span className="text-rose-400">-{fusion.negative_total.toFixed(3)}</span>
              </div>
              <div className="text-[11px] text-slate-400">
                {summary.format === 'sysmon_jsonl' ? 'Audit-only (no attack score)' : `δ = ${fusion.delta}`}
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded p-3">
              <div className="text-slate-400">Net Fusion Score (Ef)</div>
              <div className="text-base font-mono font-semibold text-cyan-300 mt-0.5">
                {fusion.net_score.toFixed(4)}
              </div>
              <div className="text-[11px] text-slate-400">
                Adjusted sf: {fusion.adjusted_net_score.toFixed(4)}
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded p-3">
              <div className="text-slate-400">Mismatch Flags</div>
              <div className="text-base font-mono font-semibold text-amber-300 mt-0.5">
                {mismatchFlags.length}
              </div>
              <div className="text-[11px] text-slate-400">
                Candidate inconsistencies
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Manual Entry */}
      <form
        onSubmit={handleAddManual}
        className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3"
      >
        <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
          <Plus className="w-4 h-4 text-cyan-400" /> Manual Evidence Entry
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <input
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            placeholder="Case ID"
            value={manualForm.case_id}
            onChange={(e) => setManualForm({ ...manualForm, case_id: e.target.value })}
          />
          <input
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            placeholder="Host ID"
            value={manualForm.host_id}
            onChange={(e) => setManualForm({ ...manualForm, host_id: e.target.value })}
          />
          <input
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            placeholder="Source Channel"
            value={manualForm.source_channel}
            onChange={(e) => setManualForm({ ...manualForm, source_channel: e.target.value })}
          />
          <input
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            placeholder="Image Path"
            value={manualForm.image_path}
            onChange={(e) => setManualForm({ ...manualForm, image_path: e.target.value })}
          />
          <select
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            value={manualForm.facet}
            onChange={(e) => setManualForm({ ...manualForm, facet: e.target.value as Facet })}
          >
            {(['IOC', 'MEM', 'NET', 'DROP', 'TRUST'] as Facet[]).map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
          <select
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            value={manualForm.polarity}
            onChange={(e) =>
              setManualForm({ ...manualForm, polarity: Number(e.target.value) as Polarity })
            }
          >
            <option value={1}>+1 (Supporting)</option>
            <option value={-1}>-1 (Refuting)</option>
            <option value={0}>0 (Neutral)</option>
          </select>
          <input
            type="number"
            step="0.01"
            min="0"
            className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200"
            placeholder="Strength"
            value={manualForm.strength}
            onChange={(e) => setManualForm({ ...manualForm, strength: Number(e.target.value) })}
          />
          <button
            type="submit"
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium"
          >
            Add Record
          </button>
        </div>
      </form>

      {/* Preview Table */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 text-sm font-medium text-slate-200">
          Normalized Records Preview ({records.length})
        </div>
        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">ID</th>
                <th className="px-3 py-2">Source</th>
                <th className="px-3 py-2">Facet</th>
                <th className="px-3 py-2">Pol</th>
                <th className="px-3 py-2">Strength</th>
                <th className="px-3 py-2">Image Path</th>
                <th className="px-3 py-2">Process GUID</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {records.slice(0, 50).map((r) => (
                <tr key={r.record_id} className="hover:bg-slate-800/40">
                  <td className="px-3 py-2 text-cyan-300">{r.record_id}</td>
                  <td className="px-3 py-2 text-slate-300">{r.source_channel}</td>
                  <td className="px-3 py-2 text-slate-200">{r.facet}</td>
                  <td className="px-3 py-2 text-slate-300">{r.polarity}</td>
                  <td className="px-3 py-2 text-slate-200">{r.strength.toFixed(3)}</td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[220px]">
                    {r.image_path ?? '—'}
                  </td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[180px]">
                    {r.actor_process_guid ?? '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
