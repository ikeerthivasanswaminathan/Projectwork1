import { EvidenceRecord, MismatchFlag } from '@/types/forensifuse';
import { normalizeImagePath } from '@/lib/association/associationEngine';

export const MISMATCH_SEVERITIES = {
  hash: 0.4,
  owner: 0.3,
  timestamp: 0.2,
} as const;

const TIMESTAMP_TOLERANCE_MS = 2000;

function parseUtcMillis(ts: string | null, tz: string | null): number | null {
  if (!ts || !tz) return null;
  const tzClean = tz.trim().toLowerCase();
  if (tzClean === '' || tzClean === 'unknown') return null;

  const trimmed = ts.trim();
  const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const isoCandidate = hasOffset
    ? trimmed
    : tzClean === 'utc' || tzClean === 'gmt'
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;

  const ms = Date.parse(isoCandidate);
  return Number.isFinite(ms) ? ms : null;
}

export function runMismatchAudit(
  records: EvidenceRecord[],
  caseSensitivePaths = false
): MismatchFlag[] {
  const flags: MismatchFlag[] = [];
  const seenPairs = new Set<string>();
  let flagIdx = 1;

  for (let i = 0; i < records.length; i++) {
    const a = records[i];
    if (!a.object_role) continue;

    for (let j = i + 1; j < records.length; j++) {
      const b = records[j];
      if (!b.object_role) continue;

      // Must share case, host, and object_role
      if (a.case_id !== b.case_id || a.host_id !== b.host_id) continue;
      if (a.object_role.trim().toLowerCase() !== b.object_role.trim().toLowerCase()) continue;

      // Conservative guard: if both explicit instance_keys are present and differ, decline
      if (
        a.instance_key &&
        b.instance_key &&
        a.instance_key.trim() !== b.instance_key.trim()
      ) {
        continue;
      }

      // Must share either explicit instance_key or normalized image_path
      const sameInstance =
        a.instance_key &&
        b.instance_key &&
        a.instance_key.trim() === b.instance_key.trim();
      const pathA = normalizeImagePath(a.image_path, caseSensitivePaths);
      const pathB = normalizeImagePath(b.image_path, caseSensitivePaths);
      const samePath = pathA !== null && pathB !== null && pathA === pathB;

      if (!sameInstance && !samePath) continue;

      const pairKeyBase = [a.record_id, b.record_id].sort().join('::');

      // 1. Hash mismatch (same algorithm)
      if (
        a.content_hash &&
        b.content_hash &&
        a.hash_algorithm &&
        b.hash_algorithm &&
        a.hash_algorithm.toLowerCase() !== 'unknown' &&
        a.hash_algorithm.toLowerCase() === b.hash_algorithm.toLowerCase() &&
        a.content_hash.toLowerCase() !== b.content_hash.toLowerCase()
      ) {
        const key = `hash::${pairKeyBase}`;
        if (!seenPairs.has(key)) {
          seenPairs.add(key);
          flags.push({
            flag_id: `mm-${flagIdx++}`,
            type: 'hash',
            severity: MISMATCH_SEVERITIES.hash,
            record_id_a: a.record_id,
            record_id_b: b.record_id,
            source_ref_a: a.source_reference,
            source_ref_b: b.source_reference,
            value_a: `${a.hash_algorithm}:${a.content_hash}`,
            value_b: `${b.hash_algorithm}:${b.content_hash}`,
            case_id: a.case_id,
            host_id: a.host_id,
            object_role: a.object_role,
            status: 'pending',
            reason: `Differing ${a.hash_algorithm.toUpperCase()} digests for compatible ${a.object_role} records.`,
          });
        }
      }

      // 2. Owner mismatch (same role)
      if (
        a.owner &&
        b.owner &&
        a.owner.trim().toLowerCase() !== b.owner.trim().toLowerCase()
      ) {
        const key = `owner::${pairKeyBase}`;
        if (!seenPairs.has(key)) {
          seenPairs.add(key);
          flags.push({
            flag_id: `mm-${flagIdx++}`,
            type: 'owner',
            severity: MISMATCH_SEVERITIES.owner,
            record_id_a: a.record_id,
            record_id_b: b.record_id,
            source_ref_a: a.source_reference,
            source_ref_b: b.source_reference,
            value_a: a.owner,
            value_b: b.owner,
            case_id: a.case_id,
            host_id: a.host_id,
            object_role: a.object_role,
            status: 'pending',
            reason: `Differing owner attributes for compatible ${a.object_role} records.`,
          });
        }
      }

      // 3. Timestamp mismatch (same event_kind, known timezone, |dt| > 2s)
      if (
        a.event_kind &&
        b.event_kind &&
        a.event_kind.trim().toLowerCase() === b.event_kind.trim().toLowerCase()
      ) {
        const msA = parseUtcMillis(a.timestamp, a.timezone);
        const msB = parseUtcMillis(b.timestamp, b.timezone);
        if (msA !== null && msB !== null && Math.abs(msA - msB) > TIMESTAMP_TOLERANCE_MS) {
          const key = `timestamp::${pairKeyBase}`;
          if (!seenPairs.has(key)) {
            seenPairs.add(key);
            flags.push({
              flag_id: `mm-${flagIdx++}`,
              type: 'timestamp',
              severity: MISMATCH_SEVERITIES.timestamp,
              record_id_a: a.record_id,
              record_id_b: b.record_id,
              source_ref_a: a.source_reference,
              source_ref_b: b.source_reference,
              value_a: `${a.timestamp} (${a.timezone})`,
              value_b: `${b.timestamp} (${b.timezone})`,
              case_id: a.case_id,
              host_id: a.host_id,
              object_role: a.object_role,
              status: 'pending',
              reason: `UTC timestamp delta (${Math.round(Math.abs(msA - msB) / 1000)}s) exceeds 2s tolerance for ${a.event_kind}.`,
            });
          }
        }
      }
    }
  }

  return flags;
}
