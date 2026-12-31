import { describe, it, expect } from 'vitest';
import {
  normalizeImagePath,
  runAllAssociationRules,
  runAssociationRule,
} from '@/lib/association/associationEngine';
import { runEvidenceFusion } from '@/lib/fusion/fusionEngine';
import { applyCalibrationMap, fitCalibrationMap } from '@/lib/calibration/calibrationEngine';
import { computeBrierScore } from '@/lib/metrics/calibrationMetrics';
import {
  parseEvidenceText,
  parseSysmonJsonl,
  parseVolatilityJson,
} from '@/lib/parsers/evidenceParser';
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

  it('parses flat and nested Sysmon JSONL and prioritizes SHA-256 over MD5/SHA-1', () => {
    const jsonl = [
      JSON.stringify({
        EventID: 1,
        Hostname: 'HOST-A',
        ProcessGuid: '{G-1}',
        Image: 'C:\\Windows\\System32\\cmd.exe',
        Hashes: 'MD5=1111,SHA1=2222,SHA256=aaaa,IMPHASH=3333',
        UtcTime: '2026-10-12 10:00:00.000',
        User: 'CORP\\alice',
      }),
      JSON.stringify({
        Event: {
          System: {
            EventID: 3,
            Computer: 'HOST-B',
            TimeCreated: { '#attributes': { SystemTime: '2026-10-12T10:01:00Z' } },
          },
          EventData: {
            ProcessGuid: '{G-2}',
            Image: 'C:\\Temp\\beacon.exe',
            User: 'CORP\\bob',
          },
        },
      }),
    ].join('\n');

    const res = parseSysmonJsonl(jsonl, 'test.jsonl');
    expect(res.summary.validRecords).toBe(2);
    expect(res.records[0].hash_algorithm).toBe('sha256');
    expect(res.records[0].content_hash).toBe('aaaa');
    expect(res.records[0].facet).toBe('IOC');
    expect(res.records[1].host_id).toBe('HOST-B');
    expect(res.records[1].facet).toBe('NET');
    expect(res.records[1].object_role).toBe('network_socket');
  });

  it('parses Volatility 3 pslist, netscan, and malfind JSON outputs', () => {
    const volJson = JSON.stringify({
      rows: [
        { PID: 412, ImageFileName: 'explorer.exe', CreateTime: '2026-10-12T09:00:00Z' },
        { PID: 900, Owner: 'evil.exe', Proto: 'TCPv4', ForeignAddr: '203.0.113.5', ForeignPort: 443 },
        { PID: 900, Process: 'evil.exe', Protection: 'PAGE_EXECUTE_READWRITE' },
      ],
    });
    const res = parseVolatilityJson(volJson, 'vol.json');
    expect(res.summary.validRecords).toBe(3);
    expect(res.records[0].facet).toBe('IOC');
    expect(res.records[1].facet).toBe('NET');
    expect(res.records[2].facet).toBe('MEM');
    expect(res.records[2].polarity).toBe(1);
    expect(res.records[2].strength).toBe(1.0);
  });

  it('parses standard CSV evidence text accurately', () => {
    const csv = [
      'record_id,case_id,host_id,source_channel,facet,polarity,strength,image_path',
      'csv-1,case-1,h-1,disk,IOC,1,1.5,"C:\\Temp\\a.exe"',
    ].join('\n');
    const res = parseEvidenceText(csv, 'test.csv', 'csv');
    expect(res.summary.validRecords).toBe(1);
    expect(res.records[0].strength).toBe(1.5);
    expect(res.records[0].image_path).toBe('C:\\Temp\\a.exe');
  });
});
