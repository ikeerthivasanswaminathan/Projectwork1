'use client';

import React, { useEffect, useState, useCallback, useRef } from 'react';
import { Sidebar, NavSection } from '@/components/Sidebar';
import { OverviewDashboard } from '@/components/OverviewDashboard';
import { IngestionModule } from '@/components/IngestionModule';
import { AssociationModule } from '@/components/AssociationModule';
import { FusionModule } from '@/components/FusionModule';
import { CalibrationModule } from '@/components/CalibrationModule';
import { MismatchModule } from '@/components/MismatchModule';
import { ReportsModule } from '@/components/ReportsModule';
import { MethodologyModule } from '@/components/MethodologyModule';
import { SettingsModule } from '@/components/SettingsModule';
import {
  AppSettings,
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

const STORAGE_STATE_KEY = 'forensifuse_state_v1';
const STORAGE_SETTINGS_KEY = 'forensifuse_settings_v1';

const DEFAULT_SETTINGS: AppSettings = {
  analysisMode: 'client',
  persistSession: true,
  biasB: 0,
  defaultSeed: 100,
  defaultCondition: 'iid',
  defaultScenarios: 300,
  includeMismatchesInPdf: true,
  includeTraceInPdf: true,
};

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
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [delta, setDelta] = useState(0.5);
  const [rhoMax, setRhoMax] = useState(0);
  const [isRunningSynthetic, setIsRunningSynthetic] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [lastEngineUsed, setLastEngineUsed] = useState('client (local TS)');
  const hasHydratedRef = useRef(false);

  const recomputePipeline = useCallback(
    (
      records: EvidenceRecord[],
      rule: AssociationRule,
      caseSensitive: boolean,
      d: number,
      rMax: number,
      biasB: number
    ) => {
      const associationResults = runAllAssociationRules(records, caseSensitive);
      const mismatchFlags = runMismatchAudit(records, caseSensitive);
      const fusionResult = runEvidenceFusion(records, associationResults[rule], {
        delta: d,
        rhoMax: rMax,
        biasB,
        mismatchFlags,
      });
      return { associationResults, mismatchFlags, fusionResult };
    },
    []
  );

  const executePipeline = useCallback(
    async (
      records: EvidenceRecord[],
      rule: AssociationRule,
      caseSensitive: boolean,
      d: number,
      rMax: number,
      biasB: number,
      mode: 'client' | 'api'
    ) => {
      if (mode === 'api') {
        setIsAnalyzing(true);
        try {
          const res = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              records,
              activeRule: rule,
              caseSensitivePaths: caseSensitive,
              delta: d,
              rhoMax: rMax,
              biasB,
            }),
          });
          if (res.ok) {
            const data = await res.json();
            setLastEngineUsed('server API (/api/analyze)');
            return {
              associationResults: data.associationResults as InvestigationState['association_results'],
              mismatchFlags: data.mismatchFlags as InvestigationState['mismatch_flags'],
              fusionResult: data.fusionResult as InvestigationState['fusion_result'],
            };
          }
        } catch {
          // Fall back to local engine below
        } finally {
          setIsAnalyzing(false);
        }
      }
      setLastEngineUsed('client (local TS)');
      return recomputePipeline(records, rule, caseSensitive, d, rMax, biasB);
    },
    [recomputePipeline]
  );

  useEffect(() => {
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      try {
        const rawSettings = sessionStorage.getItem(STORAGE_SETTINGS_KEY);
        let loadedSettings: AppSettings = DEFAULT_SETTINGS;
        if (rawSettings) {
          loadedSettings = { ...DEFAULT_SETTINGS, ...JSON.parse(rawSettings) };
          setSettings(loadedSettings);
        }
        if (loadedSettings.persistSession) {
          const rawState = sessionStorage.getItem(STORAGE_STATE_KEY);
          if (rawState) {
            const parsed = JSON.parse(rawState) as InvestigationState;
            if (parsed && Array.isArray(parsed.records)) {
              setState(parsed);
              if (parsed.fusion_result) {
                setDelta(parsed.fusion_result.delta);
                setRhoMax(parsed.fusion_result.rho_max);
              }
            }
          }
        }
      } catch {
        // Ignore storage access or parse errors
      } finally {
        hasHydratedRef.current = true;
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!hasHydratedRef.current) return;
    try {
      sessionStorage.setItem(STORAGE_SETTINGS_KEY, JSON.stringify(settings));
      if (settings.persistSession) {
        sessionStorage.setItem(STORAGE_STATE_KEY, JSON.stringify(state));
      } else {
        sessionStorage.removeItem(STORAGE_STATE_KEY);
      }
    } catch {
      // Ignore storage quota errors
    }
  }, [state, settings]);

  const handleLoadSample = () => {
    setDelta(0.5);
    setRhoMax(0);
    setSettings((prev) => ({ ...prev, biasB: 0 }));
    setLastEngineUsed('client (local TS)');
    setState(buildInitialState());
  };

  const handleReset = () => {
    setDelta(0.5);
    setRhoMax(0);
    const emptyAssoc = runAllAssociationRules([], false);
    const emptyFusion = runEvidenceFusion([], emptyAssoc.transitive_path_hash, {
      delta: 0.5,
      rhoMax: 0,
      biasB: settings.biasB,
      mismatchFlags: [],
    });
    setLastEngineUsed('client (local TS)');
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
    void executePipeline(
      records,
      state.active_rule,
      state.case_sensitive_paths,
      delta,
      rhoMax,
      settings.biasB,
      settings.analysisMode
    ).then(({ associationResults, mismatchFlags, fusionResult }) => {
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
    });
  };

  const handleSelectRule = (rule: AssociationRule) => {
    if (!state.association_results) return;
    const fusionResult = runEvidenceFusion(state.records, state.association_results[rule], {
      delta,
      rhoMax,
      biasB: settings.biasB,
      mismatchFlags: state.mismatch_flags,
    });
    setState((prev) => ({ ...prev, active_rule: rule, fusion_result: fusionResult }));
  };

  const handleToggleCaseSensitive = (val: boolean) => {
    void executePipeline(
      state.records,
      state.active_rule,
      val,
      delta,
      rhoMax,
      settings.biasB,
      settings.analysisMode
    ).then(({ associationResults, mismatchFlags, fusionResult }) => {
      setState((prev) => ({
        ...prev,
        case_sensitive_paths: val,
        association_results: associationResults,
        mismatch_flags: mismatchFlags,
        fusion_result: fusionResult,
      }));
    });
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
        biasB: settings.biasB,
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
        biasB: settings.biasB,
        mismatchFlags: state.mismatch_flags,
      }
    );
    setState((prev) => ({ ...prev, fusion_result: fusionResult }));
  };

  const handleUpdateSettings = (patch: Partial<AppSettings>) => {
    const next = { ...settings, ...patch };
    setSettings(next);
    if (patch.biasB !== undefined && state.association_results) {
      const fusionResult = runEvidenceFusion(
        state.records,
        state.association_results[state.active_rule],
        {
          delta,
          rhoMax,
          biasB: next.biasB,
          mismatchFlags: state.mismatch_flags,
        }
      );
      setState((s) => ({ ...s, fusion_result: fusionResult }));
    }
  };

  const handleUpdateMeta = (patch: { investigation_id?: string; title?: string }) => {
    setState((prev) => ({ ...prev, ...patch }));
  };

  const handleRerunAnalysis = () => {
    void executePipeline(
      state.records,
      state.active_rule,
      state.case_sensitive_paths,
      delta,
      rhoMax,
      settings.biasB,
      settings.analysisMode
    ).then(({ associationResults, mismatchFlags, fusionResult }) => {
      setState((prev) => ({
        ...prev,
        status: mismatchFlags.length > 0 ? 'needs_review' : 'analyzed',
        association_results: associationResults,
        mismatch_flags: mismatchFlags,
        fusion_result: fusionResult,
      }));
    });
  };

  const handleClearSavedSession = () => {
    try {
      sessionStorage.removeItem(STORAGE_STATE_KEY);
      sessionStorage.removeItem(STORAGE_SETTINGS_KEY);
    } catch {
      // Ignore storage errors
    }
  };

  const handleExportFullState = () => {
    const blob = new Blob([JSON.stringify({ state, settings }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${state.investigation_id || 'forensifuse'}-full-state.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDeleteRecord = (recordId: string) => {
    const remaining = state.records.filter((r) => r.record_id !== recordId);
    void executePipeline(
      remaining,
      state.active_rule,
      state.case_sensitive_paths,
      delta,
      rhoMax,
      settings.biasB,
      settings.analysisMode
    ).then(({ associationResults, mismatchFlags, fusionResult }) => {
      setState((prev) => ({
        ...prev,
        records: remaining,
        status:
          remaining.length === 0
            ? 'ready'
            : mismatchFlags.length > 0
            ? 'needs_review'
            : 'analyzed',
        association_results: associationResults,
        mismatch_flags: mismatchFlags,
        fusion_result: fusionResult,
      }));
    });
  };

  const handleUpdateMismatchStatus = (flagId: string, status: MismatchStatus) => {
    const updatedFlags = state.mismatch_flags.map((f) =>
      f.flag_id === flagId ? { ...f, status } : f
    );
    const fusionResult = state.association_results
      ? runEvidenceFusion(state.records, state.association_results[state.active_rule], {
          delta,
          rhoMax,
          biasB: settings.biasB,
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
                handleRunSynthetic(
                  settings.defaultSeed,
                  settings.defaultCondition,
                  settings.defaultScenarios
                );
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
              onDeleteRecord={handleDeleteRecord}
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
              key={`${settings.defaultSeed}-${settings.defaultCondition}-${settings.defaultScenarios}`}
              evaluation={state.synthetic_evaluation}
              onRunEvaluation={handleRunSynthetic}
              isRunning={isRunningSynthetic}
              defaultSeed={settings.defaultSeed}
              defaultCondition={settings.defaultCondition}
              defaultScenarios={settings.defaultScenarios}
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
          {section === 'reports' && (
            <ReportsModule
              state={state}
              includeMismatchesInPdf={settings.includeMismatchesInPdf}
              includeTraceInPdf={settings.includeTraceInPdf}
            />
          )}
          {section === 'methodology' && <MethodologyModule />}
          {section === 'settings' && (
            <SettingsModule
              state={state}
              settings={settings}
              delta={delta}
              rhoMax={rhoMax}
              isAnalyzing={isAnalyzing}
              lastEngineUsed={lastEngineUsed}
              onUpdateSettings={handleUpdateSettings}
              onUpdateMeta={handleUpdateMeta}
              onSelectRule={handleSelectRule}
              onToggleCaseSensitive={handleToggleCaseSensitive}
              onChangeDelta={handleChangeDelta}
              onChangeRhoMax={handleChangeRhoMax}
              onRerunAnalysis={handleRerunAnalysis}
              onClearSavedSession={handleClearSavedSession}
              onResetSample={handleLoadSample}
              onResetEmpty={handleReset}
              onExportFullState={handleExportFullState}
            />
          )}
        </div>
      </main>
    </div>
  );
}
