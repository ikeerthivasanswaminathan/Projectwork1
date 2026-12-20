import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatNumber(n: number, decimals = 4): string {
  if (!Number.isFinite(n)) return '0';
  return n.toFixed(decimals);
}

export function sigmoid(x: number): number {
  if (x >= 0) {
    const z = Math.exp(-x);
    return 1 / (1 + z);
  }
  const z = Math.exp(x);
  return z / (1 + z);
}

export function logit(p: number): number {
  const clipped = Math.min(1 - 1e-8, Math.max(1e-8, p));
  return Math.log(clipped / (1 - clipped));
}
