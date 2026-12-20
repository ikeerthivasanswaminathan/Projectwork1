import {
  AssociationResult,
  EvidenceRecord,
  EvidenceTraceItem,
  Facet,
  FusionMethodScore,
  FusionResult,
  GroupContribution,
  MismatchFlag,
  Polarity,
} from '@/types/forensifuse';
import { logit } from '@/lib/utils';

const ALL_FACETS: Facet[] = ['IOC', 'MEM', 'NET', 'DROP', 'TRUST'];

function compareRecordsDeterministic(a: EvidenceRecord, b: EvidenceRecord): number {
  if (b.strength !== a.strength) {
    return b.strength - a.strength;
  }
  const srcCmp = a.source_channel.localeCompare(b.source_channel);
  if (srcCmp !== 0) return srcCmp;
  return a.source_reference.localeCompare(b.source_reference);
}

function dempsterCombine(masses: Array<{ pos: number; neg: number; frame: number }>): number {
  if (masses.length === 0) return 0.5;
  let mPos = 0;
  let mNeg = 0;
  let mFrame = 1;

  for (const m of masses) {
    const conflict = mPos * m.neg + mNeg * m.pos;
    const denom = 1 - conflict;
    if (denom <= 1e-12) {
      return 0.5;
    }
    const nextPos = (mPos * m.pos + mPos * m.frame + mFrame * m.pos) / denom;
    const nextNeg = (mNeg * m.neg + mNeg * m.frame + mFrame * m.neg) / denom;
    const nextFrame = (mFrame * m.frame) / denom;
    mPos = nextPos;
    mNeg = nextNeg;
    mFrame = nextFrame;
  }

  const pignistic = mPos + 0.5 * mFrame;
  return Math.min(1 - 1e-8, Math.max(1e-8, pignistic));
}

function globalYagerLogit(masses: Array<{ pos: number; neg: number; frame: number }>): number {
  if (masses.length === 0) return 0;
  let mPos = 0;
  let mNeg = 0;
  let mFrame = 1;
  let totalConflict = 0;

  for (const m of masses) {
    const conflict = mPos * m.neg + mNeg * m.pos;
    totalConflict += conflict;
    const nextPos = mPos * m.pos + mPos * m.frame + mFrame * m.pos;
    const nextNeg = mNeg * m.neg + mNeg * m.frame + mFrame * m.neg;
    const nextFrame = mFrame * m.frame;
    mPos = nextPos;
    mNeg = nextNeg;
    mFrame = nextFrame;
  }

  const finalFrame = mFrame + totalConflict;
  const norm = mPos + mNeg + finalFrame;
  const pignistic = norm > 0 ? (mPos + 0.5 * finalFrame) / norm : 0.5;
  return logit(pignistic);
}

function recordToMass(rec: EvidenceRecord): { pos: number; neg: number; frame: number } {
  const m = 1 - Math.exp(-Math.max(0, rec.strength));
  if (rec.polarity > 0) return { pos: m, neg: 0, frame: 1 - m };
  if (rec.polarity < 0) return { pos: 0, neg: m, frame: 1 - m };
  return { pos: 0, neg: 0, frame: 1 };
}

export function runEvidenceFusion(
  records: EvidenceRecord[],
  association: AssociationResult,
  options?: {
    delta?: number;
    rhoMax?: number;
    biasB?: number;
    mismatchFlags?: MismatchFlag[];
  }
): FusionResult {
  const delta = options?.delta ?? 0.5;
  const rhoMax = options?.rhoMax ?? 0;
  const biasB = options?.biasB ?? 0;
  const mismatchFlags = options?.mismatchFlags ?? [];

  const recordMap = new Map<string, EvidenceRecord>();
  for (const r of records) {
    recordMap.set(r.record_id, r);
  }

  // Split each connected component by (facet, polarity)
  const groups: GroupContribution[] = [];
  const trace: EvidenceTraceItem[] = [];

  const facetTotals: Record<Facet, { positive: number; negative: number; net: number; count: number }> = {
    IOC: { positive: 0, negative: 0, net: 0, count: 0 },
    MEM: { positive: 0, negative: 0, net: 0, count: 0 },
    NET: { positive: 0, negative: 0, net: 0, count: 0 },
    DROP: { positive: 0, negative: 0, net: 0, count: 0 },
    TRUST: { positive: 0, negative: 0, net: 0, count: 0 },
  };

  let naivePos = 0;
  let naiveNeg = 0;
  let geomPos = 0;
  let geomNeg = 0;
  let maxPos = 0;
  let maxNeg = 0;
  let essPos = 0;
  let essNeg = 0;

  const groupedMasses: Array<{ pos: number; neg: number; frame: number }> = [];
  const ungroupedMasses: Array<{ pos: number; neg: number; frame: number }> = [];

  for (const comp of association.components) {
    const buckets = new Map<string, EvidenceRecord[]>();
    for (const rid of comp.record_ids) {
      const rec = recordMap.get(rid);
      if (!rec) continue;
      const bKey = `${rec.facet}::${rec.polarity}`;
      const list = buckets.get(bKey);
      if (list) list.push(rec);
      else buckets.set(bKey, [rec]);
    }

    for (const [bKey, bucketRecs] of buckets) {
      const sorted = [...bucketRecs].sort(compareRecordsDeterministic);
      const facet = sorted[0].facet;
      const polarity: Polarity = sorted[0].polarity;
      const groupId = `${comp.component_id}::${bKey}`;

      let groupNaive = 0;
      let groupGeom = 0;
      const groupMax = sorted[0]?.strength ?? 0;
      const items: EvidenceTraceItem[] = [];

      sorted.forEach((rec, rank) => {
        // 0^0 = 1 convention
        const weight = delta === 0 && rank === 0 ? 1 : Math.pow(delta, rank);
        const weighted = weight * rec.polarity * rec.strength;

        groupNaive += rec.strength;
        groupGeom += weighted;

        const item: EvidenceTraceItem = {
          record_id: rec.record_id,
          group_id: groupId,
          facet: rec.facet,
          polarity: rec.polarity,
          source_channel: rec.source_channel,
          source_reference: rec.source_reference,
          raw_strength: rec.strength,
          rank,
          weight,
          weighted_contribution: weighted,
        };
        items.push(item);
        trace.push(item);
        ungroupedMasses.push(recordToMass(rec));
      });

      if (sorted.length > 0) {
        groupedMasses.push(recordToMass(sorted[0]));
      }

      const essFactor = 1 + 0.5 * (sorted.length - 1);
      const groupEss = (groupNaive / essFactor) * polarity;

      if (polarity > 0) {
        naivePos += groupNaive;
        geomPos += Math.abs(groupGeom);
        maxPos += groupMax;
        essPos += Math.abs(groupEss);
        facetTotals[facet].positive += Math.abs(groupGeom);
      } else if (polarity < 0) {
        naiveNeg += groupNaive;
        geomNeg += Math.abs(groupGeom);
        maxNeg += groupMax;
        essNeg += Math.abs(groupEss);
        facetTotals[facet].negative += Math.abs(groupGeom);
      }

      facetTotals[facet].net += groupGeom;
      facetTotals[facet].count += sorted.length;

      groups.push({
        group_id: groupId,
        component_id: comp.component_id,
        facet,
        polarity,
        record_count: sorted.length,
        naive_sum: groupNaive * polarity,
        geometric_sum: groupGeom,
        max_strength: groupMax * polarity,
        ess_sum: groupEss,
        items,
      });
    }
  }

  const netScore = geomPos - geomNeg;
  const activeFlags = mismatchFlags.filter((f) => f.status !== 'rejected');
  const severitySum = activeFlags.reduce((acc, f) => acc + f.severity, 0);
  const rhoApplied = rhoMax > 0 ? Math.min(rhoMax, severitySum) : 0;
  const adjustedNetScore = biasB + (1 - rhoApplied) * netScore;

  const groupedDsLogit = logit(dempsterCombine(groupedMasses));
  const ungroupedDsLogit = logit(dempsterCombine(ungroupedMasses));
  const yagerLogit = globalYagerLogit(ungroupedMasses);

  const methodScores: FusionMethodScore[] = [
    {
      method: 'geometric',
      label: `Geometric Discounting (δ=${delta})`,
      raw_score: netScore,
      adjusted_score: adjustedNetScore,
      positive_total: geomPos,
      negative_total: geomNeg,
      implemented: true,
    },
    {
      method: 'naive',
      label: 'Naive Counting',
      raw_score: naivePos - naiveNeg,
      adjusted_score: biasB + (1 - rhoApplied) * (naivePos - naiveNeg),
      positive_total: naivePos,
      negative_total: naiveNeg,
      implemented: true,
    },
    {
      method: 'max_group',
      label: 'Maximum-per-Group',
      raw_score: maxPos - maxNeg,
      adjusted_score: biasB + (1 - rhoApplied) * (maxPos - maxNeg),
      positive_total: maxPos,
      negative_total: maxNeg,
      implemented: true,
    },
    {
      method: 'ess',
      label: 'ESS-Style Discount',
      raw_score: essPos - essNeg,
      adjusted_score: biasB + (1 - rhoApplied) * (essPos - essNeg),
      positive_total: essPos,
      negative_total: essNeg,
      implemented: true,
    },
    {
      method: 'grouped_dempster',
      label: 'Grouped Dempster (logit)',
      raw_score: groupedDsLogit,
      adjusted_score: groupedDsLogit,
      positive_total: geomPos,
      negative_total: geomNeg,
      implemented: true,
    },
    {
      method: 'ungrouped_dempster',
      label: 'Ungrouped Dempster (logit)',
      raw_score: ungroupedDsLogit,
      adjusted_score: ungroupedDsLogit,
      positive_total: naivePos,
      negative_total: naiveNeg,
      implemented: true,
    },
    {
      method: 'global_yager',
      label: 'Global Yager (logit)',
      raw_score: yagerLogit,
      adjusted_score: yagerLogit,
      positive_total: naivePos,
      negative_total: naiveNeg,
      implemented: true,
    },
    {
      method: 'lr_groups',
      label: 'LR Groups (25 features)',
      raw_score: 0,
      adjusted_score: 0,
      positive_total: 0,
      negative_total: 0,
      implemented: false,
      notes: 'Requires fitted development partition weights (evaluated in Calibration & Evaluation).',
    },
  ];

  // Ensure all facets exist in facetTotals
  for (const f of ALL_FACETS) {
    if (!facetTotals[f]) {
      facetTotals[f] = { positive: 0, negative: 0, net: 0, count: 0 };
    }
  }

  return {
    delta,
    rho_max: rhoMax,
    rho_applied: rhoApplied,
    bias_b: biasB,
    positive_total: geomPos,
    negative_total: geomNeg,
    net_score: netScore,
    adjusted_net_score: adjustedNetScore,
    facet_totals: facetTotals,
    groups,
    trace,
    method_scores: methodScores,
  };
}
