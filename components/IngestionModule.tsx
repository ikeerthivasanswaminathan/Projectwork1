'use client';

import React, { useState } from 'react';
import {
  Upload,
  Download,
  Plus,
  FileCode2,
  CheckCircle2,
  ArrowRight,
  Cpu,
  Terminal,
  Copy,
  Check,
  Trash2,
  ClipboardPaste,
} from 'lucide-react';
import {
  AssociationResult,
  EvidenceRecord,
  Facet,
  FusionResult,
  IngestionSummary,
  MismatchFlag,
  Polarity,
} from '@/types/forensifuse';
import {
  parseEvidenceText,
  parseSysmonJsonl,
  parseVolatilityJson,
} from '@/lib/parsers/evidenceParser';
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
  onDeleteRecord: (recordId: string) => void;
  onNavigate: (section: NavSection) => void;
}

type UploadMode = 'standard' | 'sysmon' | 'volatility';
type PasteFormat = 'json' | 'jsonl' | 'csv' | 'sysmon_jsonl' | 'volatility_json';

const COLLECTOR_CMD =
  'powershell -ExecutionPolicy Bypass -File .\\collect-windows-evidence.ps1';

function makeManualId(existing: EvidenceRecord[]): string {
  const existingIds = new Set(existing.map((r) => r.record_id));
  let idx = existing.length + 1;
  while (existingIds.has(`manual-${idx}`)) {
    idx++;
  }
  return `manual-${idx}`;
}

export function IngestionModule({
  records,
  summary,
  association,
  fusion,
  mismatchFlags,
  onIngest,
  onDeleteRecord,
  onNavigate,
}: IngestionModuleProps) {
  const [manualForm, setManualForm] = useState({
    record_id: '',
    case_id: 'case-manual-01',
    host_id: 'WS-01',
    source_channel: 'disk',
    source_reference: 'manual_obs_1',
    image_path: 'C:\\Windows\\Temp\\sample.exe',
    content_hash: '',
    hash_algorithm: 'sha256',
    actor_process_guid: '',
    instance_key: '',
    object_role: 'process',
    owner: '',
    event_kind: 'process_create',
    timestamp: '',
    timezone: 'UTC',
    facet: 'IOC' as Facet,
    polarity: 1 as Polarity,
    strength: 1.0,
  });

  const [pasteText, setPasteText] = useState('');
  const [pasteFormat, setPasteFormat] = useState<PasteFormat>('jsonl');
  const [appendOnImport, setAppendOnImport] = useState(false);
  const [copied, setCopied] = useState(false);
  const [dragMode, setDragMode] = useState<UploadMode | null>(null);

  const commitParsed = (
    parsedRecords: EvidenceRecord[],
    parsedSummary: IngestionSummary,
    datasetType: 'uploaded' | 'sysmon_audit'
  ) => {
    if (appendOnImport && records.length > 0) {
      const seen = new Set(records.map((r) => r.record_id));
      const deduped = parsedRecords.map((r, i) => {
        if (!seen.has(r.record_id)) {
          seen.add(r.record_id);
          return r;
        }
        const uniqueId = `${r.record_id}-imp-${Date.now()}-${i}`;
        seen.add(uniqueId);
        return { ...r, record_id: uniqueId };
      });
      const merged = [...records, ...deduped];
      onIngest(
        merged,
        {
          ...parsedSummary,
          filename: `${parsedSummary.filename} (appended)`,
          validRecords: merged.length,
        },
        datasetType
      );
      return;
    }
    onIngest(parsedRecords, parsedSummary, datasetType);
  };

  const processFileText = (text: string, filename: string, mode: UploadMode) => {
    if (mode === 'sysmon') {
      const res = parseSysmonJsonl(text, filename);
      commitParsed(res.records, res.summary, 'sysmon_audit');
      return;
    }
    if (mode === 'volatility') {
      const res = parseVolatilityJson(text, filename);
      commitParsed(res.records, res.summary, 'uploaded');
      return;
    }
    const ext = filename.split('.').pop()?.toLowerCase();
    const format = ext === 'csv' ? 'csv' : ext === 'jsonl' ? 'jsonl' : 'json';
    const res = parseEvidenceText(text, filename, format);
    commitParsed(res.records, res.summary, 'uploaded');
  };

  const handleFileUpload = async (
    e: React.ChangeEvent<HTMLInputElement>,
    mode: UploadMode
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    processFileText(text, file.name, mode);
    e.target.value = '';
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>, mode: UploadMode) => {
    e.preventDefault();
    setDragMode(null);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    const text = await file.text();
    processFileText(text, file.name, mode);
  };

  const handleParsePaste = () => {
    if (!pasteText.trim()) return;
    if (pasteFormat === 'sysmon_jsonl') {
      const res = parseSysmonJsonl(pasteText, 'pasted-sysmon.jsonl');
      commitParsed(res.records, res.summary, 'sysmon_audit');
    } else if (pasteFormat === 'volatility_json') {
      const res = parseVolatilityJson(pasteText, 'pasted-volatility.json');
      commitParsed(res.records, res.summary, 'uploaded');
    } else {
      const res = parseEvidenceText(pasteText, `pasted.${pasteFormat}`, pasteFormat);
      commitParsed(res.records, res.summary, 'uploaded');
    }
    setPasteText('');
  };

  const handleAddManual = (e: React.FormEvent) => {
    e.preventDefault();
    const recordId = manualForm.record_id.trim() || makeManualId(records);
    const ts = manualForm.timestamp.trim() || new Date().toISOString();
    const newRec: EvidenceRecord = {
      record_id: recordId,
      case_id: manualForm.case_id.trim() || 'case-manual-01',
      host_id: manualForm.host_id.trim() || 'WS-01',
      source_channel: manualForm.source_channel.trim() || 'manual',
      source_reference: manualForm.source_reference.trim() || recordId,
      actor_process_guid: manualForm.actor_process_guid.trim() || null,
      image_path: manualForm.image_path.trim() || null,
      content_hash: manualForm.content_hash.trim() || null,
      hash_algorithm: manualForm.content_hash.trim() ? manualForm.hash_algorithm : null,
      instance_key:
        manualForm.instance_key.trim() || manualForm.actor_process_guid.trim() || null,
      object_role: manualForm.object_role.trim() || null,
      facet: manualForm.facet,
      polarity: manualForm.polarity,
      strength: Number.isFinite(Number(manualForm.strength))
        ? Math.max(0, Number(manualForm.strength))
        : 0,
      timestamp: ts,
      timezone: manualForm.timezone.trim() || 'UTC',
      owner: manualForm.owner.trim() || null,
      event_kind: manualForm.event_kind.trim() || null,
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
    setManualForm((prev) => ({ ...prev, record_id: '' }));
  };

  const handleCopyCmd = async () => {
    try {
      await navigator.clipboard.writeText(COLLECTOR_CMD);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked
    }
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

  const inputClass =
    'bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Evidence Ingestion</h1>
          <p className="text-sm text-slate-400">
            Upload, drag-and-drop, paste, manually add, or collect live Windows host artifacts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start">
          <label className="flex items-center gap-2 text-xs text-slate-300 bg-[#111827] border border-slate-800 px-3 py-2 rounded-md cursor-pointer">
            <input
              type="checkbox"
              checked={appendOnImport}
              onChange={(e) => setAppendOnImport(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            Append to existing records
          </label>
          <button
            type="button"
            onClick={downloadNormalized}
            className="px-3 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-2"
          >
            <Download className="w-4 h-4 text-cyan-400" /> Export Normalized JSON
          </button>
        </div>
      </div>

      {/* Uploaders (3 cards with drag & drop) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <UploadCard
          icon={Upload}
          iconColor="text-cyan-400"
          title="Standard Schema (JSON / JSONL / CSV)"
          description="Drop or browse ForensiFuse schema files, including output from the Windows collector script."
          accept=".json,.jsonl,.csv"
          fileBtnClass="file:text-cyan-300"
          active={dragMode === 'standard'}
          onDragOver={(e) => {
            e.preventDefault();
            setDragMode('standard');
          }}
          onDragLeave={() => setDragMode(null)}
          onDrop={(e) => void handleDrop(e, 'standard')}
          onChange={(e) => void handleFileUpload(e, 'standard')}
        />

        <UploadCard
          icon={FileCode2}
          iconColor="text-blue-400"
          title="Sysmon JSONL Adapter"
          description="Accepts flat OTRF-style or nested Windows Event JSONL exports. Prioritizes SHA-256 over SHA-1/MD5."
          accept=".jsonl,.json"
          fileBtnClass="file:text-blue-300"
          active={dragMode === 'sysmon'}
          onDragOver={(e) => {
            e.preventDefault();
            setDragMode('sysmon');
          }}
          onDragLeave={() => setDragMode(null)}
          onDrop={(e) => void handleDrop(e, 'sysmon')}
          onChange={(e) => void handleFileUpload(e, 'sysmon')}
        />

        <UploadCard
          icon={Cpu}
          iconColor="text-violet-400"
          title="Volatility 3 JSON Adapter"
          description="Auto-detects pslist/psscan/pstree, netscan/netstat, and malfind JSON plugin outputs."
          accept=".json"
          fileBtnClass="file:text-violet-300"
          active={dragMode === 'volatility'}
          onDragOver={(e) => {
            e.preventDefault();
            setDragMode('volatility');
          }}
          onDragLeave={() => setDragMode(null)}
          onDrop={(e) => void handleDrop(e, 'volatility')}
          onChange={(e) => void handleFileUpload(e, 'volatility')}
        />
      </div>

      {/* Downloadable Local Windows Live Collector */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
            <Terminal className="w-4 h-4 text-emerald-400" />
            Collect Live Evidence From an Affected Windows Device
          </div>
          <a
            href="/scripts/collect-windows-evidence.ps1"
            download="collect-windows-evidence.ps1"
            className="px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/30 flex items-center gap-1.5 self-start"
          >
            <Download className="w-3.5 h-3.5" /> Download Collector (.ps1)
          </a>
        </div>
        <p className="text-xs text-slate-400">
          Read-only PowerShell script (no installs, no network calls). Run it on the affected
          Windows PC (Administrator recommended) to capture running processes, executable SHA-256
          hashes, active TCP connections, and recent Sysmon events into a single{' '}
          <span className="font-mono text-slate-200">.jsonl</span> file, then upload it using{' '}
          <span className="text-cyan-300">Standard Schema</span> above.
        </p>
        <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-md px-3 py-2">
          <code className="flex-1 text-xs font-mono text-emerald-300 overflow-x-auto">
            {COLLECTOR_CMD}
          </code>
          <button
            type="button"
            onClick={() => void handleCopyCmd()}
            className="px-2 py-1 text-[11px] rounded bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1 shrink-0"
          >
            {copied ? (
              <>
                <Check className="w-3 h-3 text-emerald-400" /> Copied
              </>
            ) : (
              <>
                <Copy className="w-3 h-3" /> Copy
              </>
            )}
          </button>
        </div>
      </div>

      {/* Paste Raw Evidence */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
            <ClipboardPaste className="w-4 h-4 text-cyan-400" /> Paste Raw Evidence
          </div>
          <div className="flex items-center gap-2">
            <select
              value={pasteFormat}
              onChange={(e) => setPasteFormat(e.target.value as PasteFormat)}
              className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-xs text-slate-200"
            >
              <option value="jsonl">Standard JSONL</option>
              <option value="json">Standard JSON</option>
              <option value="csv">Standard CSV</option>
              <option value="sysmon_jsonl">Sysmon JSONL</option>
              <option value="volatility_json">Volatility 3 JSON</option>
            </select>
            <button
              type="button"
              onClick={handleParsePaste}
              disabled={!pasteText.trim()}
              className="px-3 py-1 text-xs font-medium rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white"
            >
              Parse &amp; {appendOnImport ? 'Append' : 'Load'}
            </button>
          </div>
        </div>
        <textarea
          rows={3}
          value={pasteText}
          onChange={(e) => setPasteText(e.target.value)}
          placeholder="Paste JSON, JSONL, CSV, Sysmon JSONL, or Volatility 3 JSON rows here..."
          className="w-full bg-slate-950 border border-slate-800 rounded p-2.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
        />
      </div>

      {/* Validation Summary */}
      {summary && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2">
          <h3 className="text-sm font-medium text-slate-200">Ingestion Validation Summary</h3>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
            <div>
              <span className="text-slate-400">Filename:</span>{' '}
              <span className="font-mono text-slate-200">{summary.filename}</span>
            </div>
            <div>
              <span className="text-slate-400">Format:</span>{' '}
              <span className="font-mono text-cyan-300">{summary.format}</span>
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
                {association.mixed_guid_components} mixed-GUID ({association.records_in_mixed_guid}{' '}
                recs)
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded p-3">
              <div className="text-slate-400">Supporting / Refuting</div>
              <div className="text-base font-mono font-semibold text-slate-100 mt-0.5">
                <span className="text-emerald-400">+{fusion.positive_total.toFixed(3)}</span> /{' '}
                <span className="text-rose-400">-{fusion.negative_total.toFixed(3)}</span>
              </div>
              <div className="text-[11px] text-slate-400">
                {summary.format === 'sysmon_jsonl' ? 'Audit-only (neutral)' : `δ = ${fusion.delta}`}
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
              <div className="text-[11px] text-slate-400">Candidate inconsistencies</div>
            </div>
          </div>
        </div>
      )}

      {/* Full Manual Evidence Entry */}
      <form
        onSubmit={handleAddManual}
        className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3"
      >
        <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
          <Plus className="w-4 h-4 text-cyan-400" /> Manual Evidence Entry (All Forensic Fields)
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <Field label="Record ID (optional)">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="auto"
              value={manualForm.record_id}
              onChange={(e) => setManualForm({ ...manualForm, record_id: e.target.value })}
            />
          </Field>
          <Field label="Case ID">
            <input
              className={`w-full ${inputClass}`}
              value={manualForm.case_id}
              onChange={(e) => setManualForm({ ...manualForm, case_id: e.target.value })}
            />
          </Field>
          <Field label="Host ID">
            <input
              className={`w-full ${inputClass}`}
              value={manualForm.host_id}
              onChange={(e) => setManualForm({ ...manualForm, host_id: e.target.value })}
            />
          </Field>
          <Field label="Source Channel">
            <select
              className={`w-full ${inputClass}`}
              value={manualForm.source_channel}
              onChange={(e) => setManualForm({ ...manualForm, source_channel: e.target.value })}
            >
              <option value="disk">disk</option>
              <option value="memory">memory</option>
              <option value="event">event</option>
              <option value="sysmon">sysmon</option>
              <option value="manual">manual</option>
            </select>
          </Field>

          <Field label="Source Reference">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="e.g. yara_rule_01"
              value={manualForm.source_reference}
              onChange={(e) => setManualForm({ ...manualForm, source_reference: e.target.value })}
            />
          </Field>
          <Field label="Image Path">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="C:\Windows\Temp\sample.exe"
              value={manualForm.image_path}
              onChange={(e) => setManualForm({ ...manualForm, image_path: e.target.value })}
            />
          </Field>
          <Field label="Content Hash">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="optional digest"
              value={manualForm.content_hash}
              onChange={(e) => setManualForm({ ...manualForm, content_hash: e.target.value })}
            />
          </Field>
          <Field label="Hash Algorithm">
            <select
              className={`w-full ${inputClass}`}
              value={manualForm.hash_algorithm}
              onChange={(e) => setManualForm({ ...manualForm, hash_algorithm: e.target.value })}
            >
              <option value="sha256">sha256</option>
              <option value="sha1">sha1</option>
              <option value="md5">md5</option>
              <option value="imphash">imphash</option>
            </select>
          </Field>

          <Field label="Actor Process GUID">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="{GUID...}"
              value={manualForm.actor_process_guid}
              onChange={(e) => setManualForm({ ...manualForm, actor_process_guid: e.target.value })}
            />
          </Field>
          <Field label="Instance Key">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="defaults to GUID"
              value={manualForm.instance_key}
              onChange={(e) => setManualForm({ ...manualForm, instance_key: e.target.value })}
            />
          </Field>
          <Field label="Object Role">
            <input
              className={`w-full ${inputClass}`}
              placeholder="process / file / network_socket"
              value={manualForm.object_role}
              onChange={(e) => setManualForm({ ...manualForm, object_role: e.target.value })}
            />
          </Field>
          <Field label="Owner / User">
            <input
              className={`w-full ${inputClass}`}
              placeholder="e.g. CORP\user"
              value={manualForm.owner}
              onChange={(e) => setManualForm({ ...manualForm, owner: e.target.value })}
            />
          </Field>

          <Field label="Event Kind">
            <input
              className={`w-full ${inputClass}`}
              placeholder="process_create"
              value={manualForm.event_kind}
              onChange={(e) => setManualForm({ ...manualForm, event_kind: e.target.value })}
            />
          </Field>
          <Field label="Timestamp (ISO UTC)">
            <input
              className={`w-full ${inputClass} font-mono`}
              placeholder="auto (now UTC)"
              value={manualForm.timestamp}
              onChange={(e) => setManualForm({ ...manualForm, timestamp: e.target.value })}
            />
          </Field>
          <Field label="Timezone">
            <input
              className={`w-full ${inputClass}`}
              placeholder="UTC"
              value={manualForm.timezone}
              onChange={(e) => setManualForm({ ...manualForm, timezone: e.target.value })}
            />
          </Field>
          <Field label="Facet">
            <select
              className={`w-full ${inputClass}`}
              value={manualForm.facet}
              onChange={(e) => setManualForm({ ...manualForm, facet: e.target.value as Facet })}
            >
              {(['IOC', 'MEM', 'NET', 'DROP', 'TRUST'] as Facet[]).map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </select>
          </Field>

          <Field label="Polarity">
            <select
              className={`w-full ${inputClass}`}
              value={manualForm.polarity}
              onChange={(e) =>
                setManualForm({ ...manualForm, polarity: Number(e.target.value) as Polarity })
              }
            >
              <option value={1}>+1 (Supporting)</option>
              <option value={-1}>-1 (Refuting)</option>
              <option value={0}>0 (Neutral)</option>
            </select>
          </Field>
          <Field label="Strength">
            <input
              type="number"
              step="0.01"
              min="0"
              className={`w-full ${inputClass} font-mono`}
              value={manualForm.strength}
              onChange={(e) => setManualForm({ ...manualForm, strength: Number(e.target.value) })}
            />
          </Field>
          <div className="col-span-2 flex items-end">
            <button
              type="submit"
              className="w-full px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium"
            >
              Add Record to Investigation
            </button>
          </div>
        </div>
      </form>

      {/* Preview Table */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-sm font-medium text-slate-200">
          <span>Normalized Records Preview ({records.length})</span>
          {records.length > 100 && (
            <span className="text-[11px] font-normal text-slate-400">Showing first 100 rows</span>
          )}
        </div>
        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 border-b border-slate-800">
              <tr>
                <th className="px-3 py-2">ID</th>
                <th className="px-3 py-2">Source</th>
                <th className="px-3 py-2">Facet</th>
                <th className="px-3 py-2">Pol</th>
                <th className="px-3 py-2">Strength</th>
                <th className="px-3 py-2">Image Path</th>
                <th className="px-3 py-2">Hash</th>
                <th className="px-3 py-2">Owner</th>
                <th className="px-3 py-2">Process GUID</th>
                <th className="px-3 py-2 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {records.slice(0, 100).map((r) => (
                <tr key={r.record_id} className="hover:bg-slate-800/40">
                  <td className="px-3 py-2 text-cyan-300">{r.record_id}</td>
                  <td className="px-3 py-2 text-slate-300">{r.source_channel}</td>
                  <td className="px-3 py-2 text-slate-200">{r.facet}</td>
                  <td className="px-3 py-2 text-slate-300">{r.polarity}</td>
                  <td className="px-3 py-2 text-slate-200">{r.strength.toFixed(3)}</td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[180px]">
                    {r.image_path ?? '—'}
                  </td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[110px]">
                    {r.content_hash ? `${r.hash_algorithm ?? ''}:${r.content_hash}` : '—'}
                  </td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[120px]">
                    {r.owner ?? '—'}
                  </td>
                  <td className="px-3 py-2 text-slate-400 truncate max-w-[140px]">
                    {r.actor_process_guid ?? '—'}
                  </td>
                  <td className="px-3 py-2 text-right">
                    <button
                      type="button"
                      onClick={() => onDeleteRecord(r.record_id)}
                      className="p-1 rounded text-slate-500 hover:text-rose-400 hover:bg-rose-950/40"
                      title={`Remove ${r.record_id}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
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

function UploadCard({
  icon: Icon,
  iconColor,
  title,
  description,
  accept,
  fileBtnClass,
  active,
  onDragOver,
  onDragLeave,
  onDrop,
  onChange,
}: {
  icon: React.ComponentType<{ className?: string }>;
  iconColor: string;
  title: string;
  description: string;
  accept: string;
  fileBtnClass: string;
  active: boolean;
  onDragOver: (e: React.DragEvent<HTMLDivElement>) => void;
  onDragLeave: () => void;
  onDrop: (e: React.DragEvent<HTMLDivElement>) => void;
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
}) {
  return (
    <div
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
      className={`bg-[#111827] border rounded-lg p-4 space-y-3 transition-colors ${
        active ? 'border-cyan-400 bg-cyan-500/5' : 'border-slate-800'
      }`}
    >
      <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
        <Icon className={`w-4 h-4 ${iconColor}`} /> {title}
      </div>
      <p className="text-xs text-slate-400">{description}</p>
      <input
        type="file"
        accept={accept}
        onChange={onChange}
        className={`block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border file:border-slate-700 file:text-xs file:font-medium file:bg-slate-800 hover:file:bg-slate-700 ${fileBtnClass}`}
      />
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="space-y-1">
      <span className="text-[11px] text-slate-400 block">{label}</span>
      {children}
    </label>
  );
}
