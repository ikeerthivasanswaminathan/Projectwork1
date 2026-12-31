'use client';

import React from 'react';
import { jsPDF } from 'jspdf';
import { FileDown, FileSpreadsheet, FileJson } from 'lucide-react';
import { InvestigationState } from '@/types/forensifuse';

interface ReportsModuleProps {
  state: InvestigationState;
  includeMismatchesInPdf?: boolean;
  includeTraceInPdf?: boolean;
}

export function ReportsModule({
  state,
  includeMismatchesInPdf = true,
  includeTraceInPdf = true,
}: ReportsModuleProps) {
  const activeAssoc = state.association_results?.[state.active_rule];

  const downloadPdf = () => {
    const doc = new jsPDF();
    let y = 16;
    doc.setFontSize(14);
    doc.text('ForensiFuse Investigation Report', 14, y);
    y += 8;
    doc.setFontSize(10);
    doc.text(`Investigation ID: ${state.investigation_id}`, 14, y);
    y += 6;
    doc.text(`Dataset Type: ${state.dataset_type} | Records: ${state.records.length}`, 14, y);
    y += 6;
    if (activeAssoc) {
      doc.text(
        `Association (${activeAssoc.rule_label}): ${activeAssoc.total_components} components, ${activeAssoc.mixed_guid_components} mixed-GUID (${activeAssoc.records_in_mixed_guid} records)`,
        14,
        y
      );
      y += 6;
    }
    if (state.fusion_result) {
      doc.text(
        `Fusion (delta=${state.fusion_result.delta}): E+ = ${state.fusion_result.positive_total.toFixed(
          4
        )}, E- = ${state.fusion_result.negative_total.toFixed(
          4
        )}, Net Ef = ${state.fusion_result.net_score.toFixed(4)}`,
        14,
        y
      );
      y += 6;
    }
    doc.text(`Mismatch Flags: ${state.mismatch_flags.length}`, 14, y);
    y += 8;

    const ensureSpace = (needed = 10) => {
      if (y + needed > 280) {
        doc.addPage();
        y = 16;
      }
    };

    if (includeMismatchesInPdf && state.mismatch_flags.length > 0) {
      ensureSpace(14);
      doc.setFontSize(11);
      doc.text('Candidate Mismatch Flags', 14, y);
      y += 6;
      doc.setFontSize(8);
      for (const f of state.mismatch_flags.slice(0, 30)) {
        ensureSpace(8);
        doc.text(
          `[${f.type.toUpperCase()} | sev=${f.severity.toFixed(1)} | ${f.status}] ${f.record_id_a} <-> ${f.record_id_b}: ${f.reason}`,
          14,
          y,
          { maxWidth: 182 }
        );
        y += 6;
      }
      y += 4;
    }

    if (includeTraceInPdf && state.fusion_result && state.fusion_result.trace.length > 0) {
      ensureSpace(14);
      doc.setFontSize(11);
      doc.text('Evidence Fusion Trace', 14, y);
      y += 6;
      doc.setFontSize(8);
      for (const t of state.fusion_result.trace.slice(0, 40)) {
        ensureSpace(6);
        doc.text(
          `${t.record_id} | ${t.facet} | ${t.source_channel} | rank=${t.rank} | w=${t.weight.toFixed(3)} | str=${t.raw_strength.toFixed(3)} | contrib=${t.weighted_contribution >= 0 ? '+' : ''}${t.weighted_contribution.toFixed(4)}`,
          14,
          y
        );
        y += 5;
      }
      y += 4;
    }

    ensureSpace(12);
    doc.setFontSize(9);
    doc.text(
      'Disclaimer: Raw scores and synthetic calibration metrics are not probability of guilt or real-world forensic certainty.',
      14,
      y,
      { maxWidth: 180 }
    );
    doc.save(`${state.investigation_id}-report.pdf`);
  };

  const downloadJson = () => {
    const blob = new Blob([JSON.stringify(state.records, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.investigation_id}-normalized.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadAssociationCsv = () => {
    if (!state.association_results) return;
    const header = 'rule,total_components,mixed_guid_components,records_in_mixed_guid,records_without_guid\n';
    const rows = Object.values(state.association_results)
      .map(
        (r) =>
          `"${r.rule_label}",${r.total_components},${r.mixed_guid_components},${r.records_in_mixed_guid},${r.records_without_guid}`
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.investigation_id}-association.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Investigation Reports</h1>
          <p className="text-sm text-slate-400">
            Generated directly from the active investigation state.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={downloadPdf}
            className="px-3 py-2 text-xs font-medium rounded-md bg-cyan-600 hover:bg-cyan-500 text-white flex items-center gap-1.5"
          >
            <FileDown className="w-4 h-4" /> Download PDF
          </button>
          <button
            type="button"
            onClick={downloadJson}
            className="px-3 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <FileJson className="w-4 h-4 text-blue-400" /> Export JSON
          </button>
          <button
            type="button"
            onClick={downloadAssociationCsv}
            className="px-3 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1.5"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" /> Export Association CSV
          </button>
        </div>
      </div>

      <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4 text-xs text-slate-300">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-b border-slate-800 pb-4">
          <div>
            <div className="text-slate-400">Investigation ID</div>
            <div className="font-mono text-sm text-cyan-300 mt-0.5">{state.investigation_id}</div>
          </div>
          <div>
            <div className="text-slate-400">Dataset Type</div>
            <div className="font-mono text-sm text-slate-100 mt-0.5">{state.dataset_type}</div>
          </div>
          <div>
            <div className="text-slate-400">Total Records</div>
            <div className="font-mono text-sm text-slate-100 mt-0.5">{state.records.length}</div>
          </div>
        </div>

        {activeAssoc && (
          <div>
            <h3 className="text-sm font-medium text-slate-100 mb-1">Association Diagnostics</h3>
            <p>
              Active rule: <span className="text-cyan-300">{activeAssoc.rule_label}</span> —{' '}
              {activeAssoc.total_components} connected components,{' '}
              {activeAssoc.mixed_guid_components} mixed-GUID components covering{' '}
              {activeAssoc.records_in_mixed_guid} records ({activeAssoc.records_without_guid}{' '}
              records without GUID).
            </p>
          </div>
        )}

        {state.fusion_result && (
          <div>
            <h3 className="text-sm font-medium text-slate-100 mb-1">Evidence Fusion Summary</h3>
            <p className="font-mono">
              δ = {state.fusion_result.delta} | E+ = +{state.fusion_result.positive_total.toFixed(4)}{' '}
              | E- = -{state.fusion_result.negative_total.toFixed(4)} | Net Ef ={' '}
              {state.fusion_result.net_score.toFixed(4)} | Adjusted sf ={' '}
              {state.fusion_result.adjusted_net_score.toFixed(4)}
            </p>
          </div>
        )}

        <div>
          <h3 className="text-sm font-medium text-slate-100 mb-1">
            Limitations &amp; Disclaimers
          </h3>
          <ul className="list-disc pl-5 space-y-1 text-slate-400">
            <li>
              Mixed-GUID diagnostics measure process-identity consistency, not adjudicated linkage
              accuracy.
            </li>
            <li>
              Raw evidence scores are heuristic summaries and do not represent likelihood ratios or
              probability of guilt.
            </li>
            <li>
              Mismatch flags are candidate attribute inconsistencies, not proven factual
              contradictions.
            </li>
          </ul>
        </div>
      </div>
    </div>
  );
}
