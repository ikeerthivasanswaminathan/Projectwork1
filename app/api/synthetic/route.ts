import { NextRequest, NextResponse } from 'next/server';
import { runSyntheticEvaluation } from '@/lib/synthetic/syntheticGenerator';
import { StressCondition } from '@/types/forensifuse';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const seed = Number(body.seed ?? 100);
    const condition = (body.condition ?? 'iid') as StressCondition;
    const nScenarios = Math.min(2000, Math.max(50, Number(body.nScenarios ?? 300)));

    const result = runSyntheticEvaluation(seed, condition, nScenarios);
    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Synthetic evaluation failed' },
      { status: 500 }
    );
  }
}
