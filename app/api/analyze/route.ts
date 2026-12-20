import { NextRequest, NextResponse } from 'next/server';
import { runAllAssociationRules } from '@/lib/association/associationEngine';
import { runEvidenceFusion } from '@/lib/fusion/fusionEngine';
import { runMismatchAudit } from '@/lib/mismatch/mismatchEngine';
import { AssociationRule, EvidenceRecord } from '@/types/forensifuse';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const records = (body.records ?? []) as EvidenceRecord[];
    const activeRule = (body.activeRule ?? 'transitive_path_hash') as AssociationRule;
    const caseSensitivePaths = Boolean(body.caseSensitivePaths ?? false);
    const delta = Number(body.delta ?? 0.5);
    const rhoMax = Number(body.rhoMax ?? 0);
    const biasB = Number(body.biasB ?? 0);

    if (!Array.isArray(records)) {
      return NextResponse.json({ error: 'records must be an array' }, { status: 400 });
    }

    const associationResults = runAllAssociationRules(records, caseSensitivePaths);
    const mismatchFlags = runMismatchAudit(records, caseSensitivePaths);
    const fusionResult = runEvidenceFusion(records, associationResults[activeRule], {
      delta,
      rhoMax,
      biasB,
      mismatchFlags,
    });

    return NextResponse.json({
      associationResults,
      mismatchFlags,
      fusionResult,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Analysis failed' },
      { status: 500 }
    );
  }
}
