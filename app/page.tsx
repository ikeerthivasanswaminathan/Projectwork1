'use client';

import React, { useEffect, useState, useCallback } from 'react';
import { Sidebar, NavSection } from '@/components/Sidebar';
import { OverviewDashboard } from '@/components/OverviewDashboard';
import { IngestionModule } from '@/components/IngestionModule';
import { AssociationModule } from '@/components/AssociationModule';
import { FusionModule } from '@/components/FusionModule';
import { CalibrationModule } from '@/components/CalibrationModule';
import { MismatchModule } from '@/components/MismatchModule';
import { ReportsModule } from '@/components/ReportsModule';
import { MethodologyModule } from '@/components/MethodologyModule';
import {
  AssociationRule,
  EvidenceRecord,
  IngestionSummary,
  InvestigationState,
  MismatchStatus,
  StressCondition,
} from '@/types/forensifuse';
import { SAMPLE_INVESTIGATION_ID, SAMPLE_RECORDS } from '@/data/sampleInvestigation';
import { runAllAssociationRules } from '@/lib/association/associationEngine';
import { runEvidenceFusion } from '@/lib/fusion/fusionEngine';
import { runMismatchAudit } from '@/lib/mismatch/mismatchEngine';
import { runSyntheticEvaluation } from '@/lib/synthetic/syntheticGenerator';

function buildInitialState(): InvestigationState {
  const activeRule: AssociationRule = 'transitive_path_hash';
  const associationResults = runAllAssociationRules(SAMPLE_RECORDS, false);
  const mismatchFlags = runMismatchAudit(SAMPLE_RECORDS, false);
  const fusionResult = runEvidenceFusion(SAMPLE_RECORDS, associationResults[activeRule], {
    delta: 0.5,
    rhoMax: 0,
    biasB: 0,
    mismatchFlags,
  });

  return {
    investigation_id: SAMPLE_INVESTIGATION_ID,
    title: 'Sample Cross-Tool Investigation',
    dataset_type: 'sample',
    status: mismatchFlags.length > 0 ? 'needs_review' : 'analyzed',
    records: SAMPLE_RECORDS,
    ingestion_summary: {
      filename: 'sample_investigation.json',
      format: 'sample',
      totalParsed: SAMPLE_RECORDS.length,
      validRecords: SAMPLE_RECORDS.length,
      invalidRecords: 0,
      missingFields: {},
      errors: [],
      timestamp: '2026-10-12T14:30:00.000Z',
    },
    active_rule: activeRule,
    case_sensitive_paths: false,
    association_results: associationResults,
    fusion_result: fusionResult,
    mismatch_flags: mismatchFlags,
    synthetic_evaluation: null,
  };
}

export default function ForensiFuseApp() {
  const [section, setSection] = useState<NavSection>('overview');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [state, setState] = useState<InvestigationState>(() => buildInitialState());
  const [delta, setDelta] = useState(0.5);
  const [rhoMax, setRhoMax] = useState(0);
  const [isRunningSynthetic, setIsRunningSynthetic] = useState(false);

  const recomputePipeline = useCallback(
    (
      records: EvidenceRecord[],
      rule: AssociationRule,
      caseSensitive: boolean,
      d: number,
      rMax: number
    ) => {
      const associationResults = runAllAssociationRules(records, caseSensitive);
      const mismatchFlags = runMismatchAudit(records, caseSensitive);
      const fusionResult = runEvidenceFusion(records, associationResults[rule], {
        delta: d,
        rhoMax: rMax,
        biasB: 0,
        mismatchFlags,
      });
      return { associationResults, mismatchFlags, fusionResult };
    },
    []
  );

  useEffect(() => {
    try {
      sessionStorage.setItem('forensifuse_state_v1', JSON.stringify(state));
    } catch {
      // Ignore storage quota errors
    }
  }, [state]);

  const handleLoadSample = () => {
    setDelta(0.5);
    setRhoMax(0);
    setState(buildInitialState());
  };

  const handleReset = () => {
    const emptyAssoc = runAllAssociationRules([], false);
    const emptyFusion = runEvidenceFusion([], emptyAssoc.transitive_path_hash, {
      delta: 0.5,
      rhoMax: 0,
      biasB: 0,
      mismatchFlags: [],
    });
    setState({
      investigation_id: 'INV-EMPTY',
      title: 'New Investigation',
      dataset_type: 'uploaded',
      status: 'ready',
      records: [],
      ingestion_summary: null,
      active_rule: 'transitive_path_hash',
      case_sensitive_paths: false,
      association_results: emptyAssoc,
      fusion_result: emptyFusion,
      mismatch_flags: [],
      synthetic_evaluation: null,
    });
  };

  const handleIngest = (
    records: EvidenceRecord[],
    summary: IngestionSummary,
    datasetType: 'uploaded' | 'sysmon_audit'
  ) => {
    const { associationResults, mismatchFlags, fusionResult } = recomputePipeline(
      records,
      state.active_rule,
      state.case_sensitive_paths,
      delta,
      rhoMax
    );
    setState((prev) => ({
      ...prev,
      investigation_id: `INV-${Date.now().toString().slice(-6)}`,
      dataset_type: datasetType,
      status: mismatchFlags.length > 0 ? 'needs_review' : 'analyzed',
      records,
      ingestion_summary: summary,
      association_results: associationResults,
      mismatch_flags: mismatchFlags,
      fusion_result: fusionResult,
    }));
  };

  const handleSelectRule = (rule: AssociationRule) => {
    if (!state.association_results) return;
    const fusionResult = runEvidenceFusion(state.records, state.association_results[rule], {
      delta,
      rhoMax,
      biasB: 0,
      mismatchFlags: state.mismatch_flags,
    });
    setState((prev) => ({ ...prev, active_rule: rule, fusion_result: fusionResult }));
  };

  const handleToggleCaseSensitive = (val: boolean) => {
    const { associationResults, mismatchFlags, fusionResult } = recomputePipeline(
      state.records,
      state.active_rule,
      val,
      delta,
      rhoMax
    );
    setState((prev) => ({
      ...prev,
      case_sensitive_paths: val,
      association_results: associationResults,
      mismatch_flags: mismatchFlags,
      fusion_result: fusionResult,
    }));
  };

  const handleChangeDelta = (newDelta: number) => {
    setDelta(newDelta);
    if (!state.association_results) return;
    const fusionResult = runEvidenceFusion(
      state.records,
      state.association_results[state.active_rule],
      {
        delta: newDelta,
        rhoMax,
        biasB: 0,
        mismatchFlags: state.mismatch_flags,
      }
    );
    setState((prev) => ({ ...prev, fusion_result: fusionResult }));
  };

  const handleChangeRhoMax = (newRho: number) => {
    setRhoMax(newRho);
    if (!state.association_results) return;
    const fusionResult = runEvidenceFusion(
      state.records,
      state.association_results[state.active_rule],
      {
        delta,
        rhoMax: newRho,
        biasB: 0,
        mismatchFlags: state.mismatch_flags,
      }
    );
    setState((prev) => ({ ...prev, fusion_result: fusionResult }));
  };

  const handleUpdateMismatchStatus = (flagId: string, status: MismatchStatus) => {
    const updatedFlags = state.mismatch_flags.map((f) =>
      f.flag_id === flagId ? { ...f, status } : f
    );
    const fusionResult = state.association_results
      ? runEvidenceFusion(state.records, state.association_results[state.active_rule], {
          delta,
          rhoMax,
          biasB: 0,
          mismatchFlags: updatedFlags,
        })
      : state.fusion_result;

    setState((prev) => ({
      ...prev,
      mismatch_flags: updatedFlags,
      fusion_result: fusionResult,
    }));
  };

  const handleRunSynthetic = async (
    seed = 100,
    condition: StressCondition = 'iid',
    nScenarios = 300
  ) => {
    setIsRunningSynthetic(true);
    try {
      const res = await fetch('/api/synthetic', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ seed, condition, nScenarios }),
      });
      if (res.ok) {
        const data = await res.json();
        setState((prev) => ({ ...prev, synthetic_evaluation: data }));
      } else {
        const fallback = runSyntheticEvaluation(seed, condition, nScenarios);
        setState((prev) => ({ ...prev, synthetic_evaluation: fallback }));
      }
    } catch {
      const fallback = runSyntheticEvaluation(seed, condition, nScenarios);
      setState((prev) => ({ ...prev, synthetic_evaluation: fallback }));
    } finally {
      setIsRunningSynthetic(false);
    }
  };

  return (
    <div className="min-h-screen flex bg-[#0B1120] text-slate-100">
      <Sidebar
        active={section}
        onSelect={setSection}
        mismatchCount={state.mismatch_flags.filter((f) => f.status === 'pending').length}
        mobileOpen={mobileOpen}
        onToggleMobile={() => setMobileOpen((o) => !o)}
      />

      <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {section === 'overview' && (
            <OverviewDashboard
              state={state}
              onLoadSample={handleLoadSample}
              onReset={handleReset}
              onRunAssociation={() => setSection('association')}
              onRunFusion={() => setSection('fusion')}
              onRunMismatch={() => setSection('mismatch')}
              onRunSynthetic={() => {
                handleRunSynthetic(100, 'iid', 300);
                setSection('calibration');
              }}
              onNavigate={setSection}
            />
          )}
          {section === 'ingestion' && (
            <IngestionModule
              records={state.records}
              summary={state.ingestion_summary}
              association={state.association_results?.[state.active_rule] ?? null}
              fusion={state.fusion_result}
              mismatchFlags={state.mismatch_flags}
              onIngest={handleIngest}
              onNavigate={setSection}
            />
          )}
          {section === 'association' && (
            <AssociationModule
              results={state.association_results}
              activeRule={state.active_rule}
              caseSensitivePaths={state.case_sensitive_paths}
              onSelectRule={handleSelectRule}
              onToggleCaseSensitive={handleToggleCaseSensitive}
            />
          )}
          {section === 'fusion' && (
            <FusionModule
              fusion={state.fusion_result}
              delta={delta}
              onChangeDelta={handleChangeDelta}
            />
          )}
          {section === 'calibration' && (
            <CalibrationModule
              evaluation={state.synthetic_evaluation}
              onRunEvaluation={handleRunSynthetic}
              isRunning={isRunningSynthetic}
            />
          )}
          {section === 'mismatch' && (
            <MismatchModule
              flags={state.mismatch_flags}
              fusion={state.fusion_result}
              rhoMax={rhoMax}
              onChangeRhoMax={handleChangeRhoMax}
              onUpdateStatus={handleUpdateMismatchStatus}
            />
          )}
          {section === 'reports' && <ReportsModule state={state} />}
          {section === 'methodology' && <MethodologyModule />}
        </div>
      </main>
    </div>
  );
}
