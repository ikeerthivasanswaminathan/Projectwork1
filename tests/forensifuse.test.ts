import { describe, it, expect } from 'vitest';
import {
  normalizeImagePath,
  runAllAssociationRules,
  runAssociationRule,
} from '@/lib/association/associationEngine';
import { runEvidenceFusion } from '@/lib/fusion/fusionEngine';
import { applyCalibrationMap, fitCalibrationMap } from '@/lib/calibration/calibrationEngine';
import { computeBrierScore } from '@/lib/metrics/calibrationMetrics';
import { EvidenceRecord } from '@/types/forensifuse';

function makeRec(overrides: Partial<EvidenceRecord>): EvidenceRecord {
  return {
    record_id: 'r1',
    case_id: 'c1',
    host_id: 'h1',
    source_channel: 'disk',
    source_reference: 'ref1',
    actor_process_guid: null,
    image_path: null,
    content_hash: null,
    hash_algorithm: null,
    instance_key: null,
    object_role: 'process',
    facet: 'IOC',
    polarity: 1,
    strength: 1,
    timestamp: null,
    timezone: null,
    owner: null,
    ...overrides,
  };
}

describe('ForensiFuse Core Mathematical & Association Tests', () => {
  it('normalizes image paths for Windows (case-insensitive) and POSIX (case-sensitive)', () => {
    expect(normalizeImagePath('C:\\Windows\\\\Temp\\App.EXE', false)).toBe(
      'c:/windows/temp/app.exe'
    );
    expect(normalizeImagePath('C:\\Windows\\Temp\\App.EXE', true)).toBe(
      'C:/Windows/Temp/App.EXE'
    );
  });

  it('never combines different hash algorithms even if digest strings match', () => {
    const recs = [
      makeRec({ record_id: 'r1', content_hash: 'abc123', hash_algorithm: 'sha256' }),
      makeRec({ record_id: 'r2', content_hash: 'abc123', hash_algorithm: 'md5' }),
    ];
    const res = runAssociationRule(recs, 'content_hash');
    expect(res.total_components).toBe(2);
  });

  it('computes connected components and mixed-GUID counts accurately', () => {
    const recs = [
      makeRec({
        record_id: 'r1',
        image_path: 'C:\\Temp\\x.exe',
        actor_process_guid: '{G1}',
      }),
      makeRec({
        record_id: 'r2',
        image_path: 'c:\\temp\\x.exe',
        actor_process_guid: '{G2}',
      }),
      makeRec({
        record_id: 'r3',
        image_path: 'C:\\Temp\\y.exe',
        actor_process_guid: '{G3}',
      }),
    ];
    const all = runAllAssociationRules(recs, false);
    expect(all.image_path.total_components).toBe(2);
    expect(all.image_path.mixed_guid_components).toBe(1);
    expect(all.image_path.records_in_mixed_guid).toBe(2);
    expect(all.actor_guid.mixed_guid_components).toBe(0);
  });

  it('demonstrates five unit-strength reports at delta=0.5 equal 1.9375', () => {
    const recs = Array.from({ length: 5 }, (_, i) =>
      makeRec({
        record_id: `r-${i}`,
        source_reference: `ref-${i}`,
        image_path: 'C:\\Temp\\dup.exe',
        facet: 'IOC',
        polarity: 1,
        strength: 1.0,
      })
    );
    const assoc = runAssociationRule(recs, 'image_path');
    const fusion = runEvidenceFusion(recs, assoc, { delta: 0.5 });
    expect(fusion.net_score).toBeCloseTo(1.9375, 6);
  });

  it('handles positive and negative evidence separately', () => {
    const recs = [
      makeRec({ record_id: 'r1', image_path: 'C:\\a.exe', facet: 'IOC', polarity: 1, strength: 2.0 }),
      makeRec({ record_id: 'r2', image_path: 'C:\\a.exe', facet: 'TRUST', polarity: -1, strength: 1.5 }),
    ];
    const assoc = runAssociationRule(recs, 'image_path');
    const fusion = runEvidenceFusion(recs, assoc, { delta: 0.5 });
    expect(fusion.positive_total).toBeCloseTo(2.0, 6);
    expect(fusion.negative_total).toBeCloseTo(1.5, 6);
    expect(fusion.net_score).toBeCloseTo(0.5, 6);
  });

  it('fits calibration map, computes Brier score, and returns 0.5 for empty evidence', () => {
    const scores = [-2, -1, 1, 2];
    const labels = [0, 0, 1, 1];
    const map = fitCalibrationMap(scores, labels);
    expect(map.slope_a).toBeGreaterThan(0);
    expect(applyCalibrationMap(0, map, true)).toBe(0.5);

    const brier = computeBrierScore([0.1, 0.9], [0, 1]);
    expect(brier).toBeCloseTo(0.01, 6);
  });
});
