import { CalibrationMetrics, ReliabilityBin } from '@/types/forensifuse';

export function computeBrierScore(probs: number[], labels: number[]): number {
  if (probs.length === 0) return 0;
  let sum = 0;
  for (let i = 0; i < probs.length; i++) {
    const diff = probs[i] - labels[i];
    sum += diff * diff;
  }
  return sum / probs.length;
}

export function computeLogLoss(probs: number[], labels: number[]): number {
  if (probs.length === 0) return 0;
  let sum = 0;
  for (let i = 0; i < probs.length; i++) {
    const p = Math.min(1 - 1e-15, Math.max(1e-15, probs[i]));
    const y = labels[i];
    sum += -(y * Math.log(p) + (1 - y) * Math.log(1 - p));
  }
  return sum / probs.length;
}

export function computeReliabilityBins(
  probs: number[],
  labels: number[],
  numBins = 10
): { ece: number; bins: ReliabilityBin[] } {
  const n = probs.length;
  const bins: ReliabilityBin[] = Array.from({ length: numBins }, (_, m) => ({
    bin_index: m,
    lower: m / numBins,
    upper: (m + 1) / numBins,
    count: 0,
    mean_pred: 0,
    mean_obs: 0,
  }));

  if (n === 0) return { ece: 0, bins };

  const predSums = new Array(numBins).fill(0);
  const obsSums = new Array(numBins).fill(0);

  for (let i = 0; i < n; i++) {
    const p = Math.min(1, Math.max(0, probs[i]));
    let b = Math.floor(p * numBins);
    if (b >= numBins) b = numBins - 1;
    bins[b].count++;
    predSums[b] += p;
    obsSums[b] += labels[i];
  }

  let ece = 0;
  for (let m = 0; m < numBins; m++) {
    if (bins[m].count > 0) {
      bins[m].mean_pred = predSums[m] / bins[m].count;
      bins[m].mean_obs = obsSums[m] / bins[m].count;
      ece += (bins[m].count / n) * Math.abs(bins[m].mean_pred - bins[m].mean_obs);
    }
  }

  return { ece, bins };
}

export function computeRocAuc(scores: number[], labels: number[]): number {
  const n = scores.length;
  if (n === 0) return 0.5;
  let posCount = 0;
  let negCount = 0;
  for (const y of labels) {
    if (y === 1) posCount++;
    else negCount++;
  }
  if (posCount === 0 || negCount === 0) return 0.5;

  const indexed = scores.map((s, i) => ({ s, y: labels[i] })).sort((a, b) => a.s - b.s);
  let rankSum = 0;
  let i = 0;
  while (i < n) {
    let j = i;
    while (j + 1 < n && indexed[j + 1].s === indexed[i].s) {
      j++;
    }
    const avgRank = (i + 1 + j + 1) / 2;
    for (let k = i; k <= j; k++) {
      if (indexed[k].y === 1) {
        rankSum += avgRank;
      }
    }
    i = j + 1;
  }

  return (rankSum - (posCount * (posCount + 1)) / 2) / (posCount * negCount);
}

export function evaluateCalibration(
  probs: number[],
  rawScores: number[],
  labels: number[]
): CalibrationMetrics {
  const brier = computeBrierScore(probs, labels);
  const log_loss = computeLogLoss(probs, labels);
  const { ece, bins } = computeReliabilityBins(probs, labels, 10);
  const roc_auc = computeRocAuc(rawScores, labels);
  return { brier, ece, log_loss, roc_auc, bins };
}
