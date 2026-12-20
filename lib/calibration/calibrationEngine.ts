import { CalibrationMap } from '@/types/forensifuse';
import { sigmoid } from '@/lib/utils';

export function fitCalibrationMap(
  scores: number[],
  labels: number[],
  l2Reg = 1e-4,
  maxIter = 500
): CalibrationMap {
  const n = scores.length;
  if (n === 0) {
    return { mean: 0, std: 1, slope_a: 0, intercept_c: 0, n_pos: 0, n_neg: 0 };
  }

  let mean = 0;
  for (const s of scores) mean += s;
  mean /= n;

  let variance = 0;
  for (const s of scores) {
    const d = s - mean;
    variance += d * d;
  }
  const std = Math.max(Math.sqrt(variance / n), 1e-8);

  let nPos = 0;
  let nNeg = 0;
  for (const y of labels) {
    if (y === 1) nPos++;
    else nNeg++;
  }

  const targetPos = (nPos + 1) / (nPos + 2);
  const targetNeg = 1 / (nNeg + 2);

  const z = scores.map((s) => (s - mean) / std);
  const targets = labels.map((y) => (y === 1 ? targetPos : targetNeg));

  let a = 1.0;
  let c = 0.0;
  const lr = 0.2;

  for (let iter = 0; iter < maxIter; iter++) {
    let gradA = 0;
    let gradC = 0;
    for (let i = 0; i < n; i++) {
      const p = sigmoid(a * z[i] + c);
      const err = p - targets[i];
      gradA += err * z[i];
      gradC += err;
    }
    gradA = gradA / n + l2Reg * a;
    gradC = gradC / n + l2Reg * c;

    a = Math.min(100, Math.max(-100, a - lr * gradA));
    c = Math.min(100, Math.max(-100, c - lr * gradC));

    if (Math.abs(gradA) < 1e-6 && Math.abs(gradC) < 1e-6) break;
  }

  return {
    mean,
    std,
    slope_a: a,
    intercept_c: c,
    n_pos: nPos,
    n_neg: nNeg,
  };
}

export function applyCalibrationMap(
  score: number,
  map: CalibrationMap,
  isEmptyEvidence = false
): number {
  if (isEmptyEvidence) return 0.5;
  const z = (score - map.mean) / Math.max(map.std, 1e-8);
  return sigmoid(map.slope_a * z + map.intercept_c);
}

export interface LogisticRegressionModel {
  means: number[];
  stds: number[];
  weights: number[];
  bias: number;
}

export function fitLogisticRegression(
  features: number[][],
  labels: number[],
  C = 1.0,
  maxIter = 300
): LogisticRegressionModel {
  const n = features.length;
  const d = features[0]?.length ?? 0;
  if (n === 0 || d === 0) {
    return { means: [], stds: [], weights: [], bias: 0 };
  }

  const means = new Array(d).fill(0);
  const stds = new Array(d).fill(0);

  for (let i = 0; i < n; i++) {
    for (let j = 0; j < d; j++) {
      means[j] += features[i][j];
    }
  }
  for (let j = 0; j < d; j++) means[j] /= n;

  for (let i = 0; i < n; i++) {
    for (let j = 0; j < d; j++) {
      const diff = features[i][j] - means[j];
      stds[j] += diff * diff;
    }
  }
  for (let j = 0; j < d; j++) {
    stds[j] = Math.max(Math.sqrt(stds[j] / n), 1e-8);
  }

  const X = features.map((row) => row.map((v, j) => (v - means[j]) / stds[j]));
  const weights = new Array(d).fill(0);
  let bias = 0;
  const lr = 0.15;
  const l2 = 1 / (C * n);

  for (let iter = 0; iter < maxIter; iter++) {
    const gradW = new Array(d).fill(0);
    let gradB = 0;
    for (let i = 0; i < n; i++) {
      let z = bias;
      for (let j = 0; j < d; j++) z += weights[j] * X[i][j];
      const p = sigmoid(z);
      const err = p - labels[i];
      gradB += err;
      for (let j = 0; j < d; j++) gradW[j] += err * X[i][j];
    }
    bias -= lr * (gradB / n);
    for (let j = 0; j < d; j++) {
      weights[j] -= lr * (gradW[j] / n + l2 * weights[j]);
    }
  }

  return { means, stds, weights, bias };
}

export function predictLogisticRegression(
  features: number[],
  model: LogisticRegressionModel
): { prob: number; logitScore: number } {
  let z = model.bias;
  for (let j = 0; j < model.weights.length; j++) {
    const x = (features[j] - model.means[j]) / model.stds[j];
    z += model.weights[j] * x;
  }
  return { prob: sigmoid(z), logitScore: z };
}
