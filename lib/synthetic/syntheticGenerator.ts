import {
  EvaluationMethodRow,
  EvidenceRecord,
  Facet,
  StressCondition,
  SyntheticEvaluationResult,
} from '@/types/forensifuse';
import { runAllAssociationRules } from '@/lib/association/associationEngine';
import { runEvidenceFusion } from '@/lib/fusion/fusionEngine';
import {
  applyCalibrationMap,
  fitCalibrationMap,
  fitLogisticRegression,
  predictLogisticRegression,
} from '@/lib/calibration/calibrationEngine';
import { evaluateCalibration } from '@/lib/metrics/calibrationMetrics';
import { sigmoid } from '@/lib/utils';

class SeededRng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  next(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  poisson(lambda: number): number {
    if (lambda <= 0) return 0;
    const L = Math.exp(-lambda);
    let k = 0;
    let p = 1;
    do {
      k++;
      p *= this.next();
    } while (p > L);
    return k - 1;
  }
  gamma(shape: number): number {
    if (shape < 1) {
      return this.gamma(shape + 1) * Math.pow(this.next(), 1 / shape);
    }
    const d = shape - 1 / 3;
    const c = 1 / Math.sqrt(9 * d);
    while (true) {
      let x = 0;
      let v = 0;
      do {
        const u1 = Math.max(1e-12, this.next());
        const u2 = this.next();
        x = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
        v = 1 + c * x;
      } while (v <= 0);
      v = v * v * v;
      const u = this.next();
      if (u < 1 - 0.0331 * x * x * x * x) return d * v;
      if (Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
    }
  }
  beta(a: number, b: number): number {
    const x = this.gamma(a);
    const y = this.gamma(b);
    return x / (x + y);
  }
  negBinom(r: number, p: number): number {
    const rate = (this.gamma(r) * (1 - p)) / p;
    return this.poisson(rate);
  }
}

const FACETS: Facet[] = ['IOC', 'MEM', 'NET', 'DROP', 'TRUST'];
const CHANNELS = ['disk', 'memory', 'event'] as const;

const CHANNEL_CAPABILITIES: Record<(typeof CHANNELS)[number], Facet[]> = {
  disk: ['IOC', 'DROP', 'TRUST'],
  memory: ['IOC', 'MEM', 'NET'],
  event: ['IOC', 'NET', 'DROP', 'TRUST'],
};

const STRENGTH_TABLE: Record<Facet, Record<(typeof CHANNELS)[number], number>> = {
  IOC: { disk: 1.244, memory: 1.18, event: 1.241 },
  MEM: { disk: 1.257, memory: 1.257, event: 1.257 },
  NET: { disk: 0.729, memory: 0.739, event: 0.735 },
  DROP: { disk: 0.574, memory: 0.574, event: 0.574 },
  TRUST: { disk: 1.933, memory: 1.926, event: 1.92 },
};

const POS_RATES_A = [0.7, 0.58, 0.55, 0.5, 0.13];
const NEG_RATES_A = [0.14, 0.1, 0.21, 0.24, 0.63];
const LAMBDA_CHOICES = [0, 1, 3, 8];

export interface GeneratedScenario {
  scenario_id: string;
  label: 0 | 1;
  records: EvidenceRecord[];
}

export function generateSyntheticScenarios(
  seed: number,
  condition: StressCondition,
  nScenarios: number
): GeneratedScenario[] {
  const rng = new SeededRng(seed);
  const scenarios: GeneratedScenario[] = [];
  const isGenB =
    condition === 'generator_b' ||
    condition === 'b_low_prevalence' ||
    condition === 'b_high_prevalence';

  for (let s = 0; s < nScenarios; s++) {
    const caseId = `syn-${condition}-${s + 1}`;
    const hostId = 'host-syn-01';
    const records: EvidenceRecord[] = [];
    let label: 0 | 1 = 0;

    if (!isGenB) {
      label = rng.next() < 0.5 ? 1 : 0;
      const uEnt = rng.next();
      const nEntities = uEnt < 0.35 ? 1 : uEnt < 0.75 ? 2 : 3;
      const rates = label === 1 ? POS_RATES_A : NEG_RATES_A;
      const sharedPathActive = condition === 'shared_path' && rng.next() < 0.75;
      const keyDropActive = condition === 'key_drop' && rng.next() < 0.55;

      for (let e = 0; e < nEntities; e++) {
        const guid = `guid-${s}-${e}`;
        const path = sharedPathActive
          ? 'C:\\Windows\\Temp\\shared_bin.exe'
          : `C:\\ProgramData\\app_${e}\\proc_${e}.exe`;

        for (let fIdx = 0; fIdx < FACETS.length; fIdx++) {
          const facet = FACETS[fIdx];
          const eventOccurs = rng.next() < rates[fIdx];
          if (!eventOccurs) continue;

          for (const ch of CHANNELS) {
            if (!CHANNEL_CAPABILITIES[ch].includes(facet)) continue;
            const lambda =
              condition === 'extreme_redundancy'
                ? 24
                : condition === 'independent'
                ? 0
                : LAMBDA_CHOICES[Math.floor(rng.next() * LAMBDA_CHOICES.length)];
            const mult = 1 + rng.poisson(lambda);
            for (let m = 0; m < mult; m++) {
              records.push({
                record_id: `${caseId}-e${e}-${facet}-${ch}-${m}`,
                case_id: caseId,
                host_id: hostId,
                source_channel: ch,
                source_reference: `${ch}-${facet}-${e}-${m}`,
                actor_process_guid: keyDropActive ? null : guid,
                image_path: keyDropActive ? null : path,
                content_hash: keyDropActive ? null : `sha256-${e}`,
                hash_algorithm: keyDropActive ? null : 'sha256',
                instance_key: keyDropActive ? null : guid,
                object_role: 'process',
                facet,
                polarity: facet === 'TRUST' ? -1 : 1,
                strength: STRENGTH_TABLE[facet][ch],
                timestamp: '2026-10-12T10:00:00Z',
                timezone: 'UTC',
                owner: 'NT AUTHORITY\\SYSTEM',
              });
            }
          }
        }
      }
    } else {
      // Generator B
      const nEntities = 1 + Math.floor(rng.next() * 5);
      const re = rng.beta(1.3, 2.2);
      const rates = [
        0.08 + 0.75 * re,
        0.05 + 0.7 * re,
        0.15 + 0.65 * re,
        0.2 + 0.55 * re,
        0.75 - 0.55 * re,
      ];
      const entityMeans = new Array(5).fill(0);
      const entityFacets: boolean[][] = [];

      for (let e = 0; e < nEntities; e++) {
        const row: boolean[] = [];
        for (let f = 0; f < 5; f++) {
          const hit = rng.next() < rates[f];
          row.push(hit);
          if (hit) entityMeans[f] += 1 / nEntities;
        }
        entityFacets.push(row);
      }

      let eta =
        -1.5 +
        2.1 * entityMeans[0] +
        1.7 * entityMeans[1] +
        0.8 * entityMeans[2] +
        0.4 * entityMeans[3] -
        1.1 * entityMeans[4];
      if (condition === 'b_low_prevalence') eta -= 1.8;
      if (condition === 'b_high_prevalence') eta += 1.8;

      label = rng.next() < sigmoid(eta) ? 1 : 0;
      const sens = [0.82, 0.67, 0.9];
      const fa = [0.08, 0.16, 0.04];

      for (let e = 0; e < nEntities; e++) {
        const guid = `guid-b-${s}-${e}`;
        const path = `C:\\Users\\analyst\\bin_${e}.exe`;
        for (let fIdx = 0; fIdx < 5; fIdx++) {
          const facet = FACETS[fIdx];
          const trueHit = entityFacets[e][fIdx];
          for (let cIdx = 0; cIdx < CHANNELS.length; cIdx++) {
            const ch = CHANNELS[cIdx];
            if (!CHANNEL_CAPABILITIES[ch].includes(facet)) continue;
            const emitted = trueHit ? rng.next() < sens[cIdx] : rng.next() < fa[cIdx];
            if (!emitted) continue;
            const mult = 1 + rng.negBinom(2, 0.38);
            for (let m = 0; m < mult; m++) {
              records.push({
                record_id: `${caseId}-e${e}-${facet}-${ch}-${m}`,
                case_id: caseId,
                host_id: hostId,
                source_channel: ch,
                source_reference: `${ch}-${facet}-${e}-${m}`,
                actor_process_guid: guid,
                image_path: path,
                content_hash: `sha256-b-${e}`,
                hash_algorithm: 'sha256',
                instance_key: guid,
                object_role: 'process',
                facet,
                polarity: facet === 'TRUST' ? -1 : 1,
                strength: STRENGTH_TABLE[facet][ch],
                timestamp: '2026-10-12T10:00:00Z',
                timezone: 'UTC',
                owner: 'CORP\\analyst',
              });
            }
          }
        }
      }
    }

    scenarios.push({ scenario_id: caseId, label, records });
  }

  return scenarios;
}

function extractGroupFeatures(
  records: EvidenceRecord[],
  groups: ReturnType<typeof runEvidenceFusion>['groups']
): number[] {
  // 25 ordered features: 10 group counts, 10 max strength sums, total records, group count, pos sum, neg sum, mismatch(0)
  const counts = new Array(10).fill(0);
  const maxSums = new Array(10).fill(0);

  for (const g of groups) {
    const fIdx = FACETS.indexOf(g.facet);
    const pIdx = g.polarity >= 0 ? 0 : 5;
    counts[pIdx + fIdx] += 1;
    maxSums[pIdx + fIdx] += Math.abs(g.max_strength);
  }

  let posSum = 0;
  let negSum = 0;
  for (const r of records) {
    if (r.polarity > 0) posSum += r.strength;
    else if (r.polarity < 0) negSum += r.strength;
  }

  return [...counts, ...maxSums, records.length, groups.length, posSum, negSum, 0];
}

export function runSyntheticEvaluation(
  seed = 100,
  condition: StressCondition = 'iid',
  nScenarios = 300
): SyntheticEvaluationResult {
  const scenarios = generateSyntheticScenarios(seed, condition, nScenarios);

  const scored = scenarios.map((sc) => {
    const assoc = runAllAssociationRules(sc.records, false).transitive_path_hash;
    const fusion = runEvidenceFusion(sc.records, assoc, { delta: 0.5, rhoMax: 0, biasB: 0 });
    const naive = fusion.method_scores.find((m) => m.method === 'naive')?.raw_score ?? 0;
    const geom = fusion.net_score;
    const maxGrp = fusion.method_scores.find((m) => m.method === 'max_group')?.raw_score ?? 0;
    const features = extractGroupFeatures(sc.records, fusion.groups);
    return {
      label: sc.label,
      isEmpty: sc.records.length === 0,
      naive,
      geom,
      maxGrp,
      features,
    };
  });

  const devEnd = Math.floor(nScenarios * 0.6);
  const calEnd = Math.floor(nScenarios * 0.8);
  const dev = scored.slice(0, devEnd);
  const cal = scored.slice(devEnd, calEnd);
  const test = scored.slice(calEnd);

  const calLabels = cal.map((d) => d.label);
  const testLabels = test.map((d) => d.label);

  const naiveMap = fitCalibrationMap(cal.map((d) => d.naive), calLabels);
  const geomMap = fitCalibrationMap(cal.map((d) => d.geom), calLabels);
  const maxMap = fitCalibrationMap(cal.map((d) => d.maxGrp), calLabels);

  const lrModel = fitLogisticRegression(
    dev.map((d) => d.features),
    dev.map((d) => d.label),
    1.0
  );
  const lrCalLogits = cal.map((d) => predictLogisticRegression(d.features, lrModel).logitScore);
  const lrMap = fitCalibrationMap(lrCalLogits, calLabels);

  const evalMethod = (
    name: string,
    probs: number[],
    rawScores: number[]
  ): EvaluationMethodRow => {
    const m = evaluateCalibration(probs, rawScores, testLabels);
    return { method: name, ...m };
  };

  const naiveProbs = test.map((d) => applyCalibrationMap(d.naive, naiveMap, d.isEmpty));
  const geomProbs = test.map((d) => applyCalibrationMap(d.geom, geomMap, d.isEmpty));
  const maxProbs = test.map((d) => applyCalibrationMap(d.maxGrp, maxMap, d.isEmpty));
  const lrDirect = test.map((d) => predictLogisticRegression(d.features, lrModel));
  const lrCalProbs = lrDirect.map((r, i) => applyCalibrationMap(r.logitScore, lrMap, test[i].isEmpty));

  const methods: EvaluationMethodRow[] = [
    evalMethod('Naive', naiveProbs, test.map((d) => d.naive)),
    evalMethod('Geometric (0.5)', geomProbs, test.map((d) => d.geom)),
    evalMethod('Maximum/group', maxProbs, test.map((d) => d.maxGrp)),
    evalMethod('LR groups', lrDirect.map((r) => r.prob), lrDirect.map((r) => r.logitScore)),
    evalMethod('LR groups + cal.', lrCalProbs, lrDirect.map((r) => r.logitScore)),
  ];

  return {
    seed,
    condition,
    n_scenarios: nScenarios,
    dev_count: dev.length,
    cal_count: cal.length,
    test_count: test.length,
    methods,
    geometric_map: geomMap,
    timestamp: new Date().toISOString(),
  };
}
