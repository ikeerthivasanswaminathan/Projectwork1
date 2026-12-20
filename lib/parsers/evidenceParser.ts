import { EvidenceRecord, Facet, IngestionSummary, Polarity } from '@/types/forensifuse';

const VALID_FACETS: Set<string> = new Set(['IOC', 'MEM', 'NET', 'DROP', 'TRUST']);

function parseCSVLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function normalizeFacet(raw: unknown): Facet | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase();
  if (VALID_FACETS.has(upper)) return upper as Facet;
  return null;
}

function normalizePolarity(raw: unknown, facet: Facet): Polarity {
  if (raw === 1 || raw === '1' || raw === '+1' || raw === 'supporting') return 1;
  if (raw === -1 || raw === '-1' || raw === 'refuting') return -1;
  if (raw === 0 || raw === '0' || raw === 'neutral') return 0;
  return facet === 'TRUST' ? -1 : 1;
}

function validateAndNormalizeRow(
  raw: Record<string, unknown>,
  index: number,
  missingFields: Record<string, number>,
  errors: string[]
): EvidenceRecord | null {
  const record_id = String(raw.record_id ?? `rec-${index + 1}`).trim();
  const case_id = raw.case_id ? String(raw.case_id).trim() : '';
  const host_id = raw.host_id ? String(raw.host_id).trim() : '';
  const source_channel = raw.source_channel ? String(raw.source_channel).trim() : '';
  const facet = normalizeFacet(raw.facet);

  let hasMissing = false;
  if (!case_id) {
    missingFields.case_id = (missingFields.case_id || 0) + 1;
    hasMissing = true;
  }
  if (!host_id) {
    missingFields.host_id = (missingFields.host_id || 0) + 1;
    hasMissing = true;
  }
  if (!source_channel) {
    missingFields.source_channel = (missingFields.source_channel || 0) + 1;
    hasMissing = true;
  }
  if (!facet) {
    missingFields.facet = (missingFields.facet || 0) + 1;
    hasMissing = true;
  }

  const strengthNum = Number(raw.strength);
  if (!Number.isFinite(strengthNum) || strengthNum < 0) {
    missingFields.strength = (missingFields.strength || 0) + 1;
    errors.push(`Row ${index + 1}: invalid strength "${String(raw.strength)}"`);
    return null;
  }

  if (hasMissing || !facet) {
    errors.push(`Row ${index + 1} (${record_id}): missing required field(s)`);
    return null;
  }

  const strOrNull = (v: unknown): string | null => {
    if (v === undefined || v === null) return null;
    const s = String(v).trim();
    return s === '' || s.toLowerCase() === 'null' ? null : s;
  };

  return {
    record_id,
    case_id,
    host_id,
    source_channel,
    source_reference: strOrNull(raw.source_reference) ?? `ref-${index + 1}`,
    actor_process_guid: strOrNull(raw.actor_process_guid),
    image_path: strOrNull(raw.image_path),
    content_hash: strOrNull(raw.content_hash),
    hash_algorithm: strOrNull(raw.hash_algorithm)?.toLowerCase() ?? null,
    instance_key: strOrNull(raw.instance_key),
    object_role: strOrNull(raw.object_role),
    facet,
    polarity: normalizePolarity(raw.polarity, facet),
    strength: strengthNum,
    timestamp: strOrNull(raw.timestamp),
    timezone: strOrNull(raw.timezone),
    owner: strOrNull(raw.owner),
    event_kind: strOrNull(raw.event_kind),
  };
}

export function parseEvidenceText(
  content: string,
  filename: string,
  format: 'json' | 'jsonl' | 'csv'
): { records: EvidenceRecord[]; summary: IngestionSummary } {
  const missingFields: Record<string, number> = {};
  const errors: string[] = [];
  let rawRows: Record<string, unknown>[] = [];

  try {
    if (format === 'json') {
      const parsed = JSON.parse(content);
      if (Array.isArray(parsed)) {
        rawRows = parsed;
      } else if (parsed && Array.isArray(parsed.records)) {
        rawRows = parsed.records;
      } else {
        errors.push('JSON must be an array of records or an object with a "records" array.');
      }
    } else if (format === 'jsonl') {
      const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
      lines.forEach((line, idx) => {
        try {
          rawRows.push(JSON.parse(line));
        } catch {
          errors.push(`JSONL line ${idx + 1}: invalid JSON`);
        }
      });
    } else if (format === 'csv') {
      const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length < 2) {
        errors.push('CSV must include a header row and at least one data row.');
      } else {
        const headers = parseCSVLine(lines[0]);
        for (let i = 1; i < lines.length; i++) {
          const vals = parseCSVLine(lines[i]);
          const obj: Record<string, unknown> = {};
          headers.forEach((h, colIdx) => {
            obj[h] = vals[colIdx] ?? '';
          });
          rawRows.push(obj);
        }
      }
    }
  } catch (err) {
    errors.push(`Parse failure: ${err instanceof Error ? err.message : 'Unknown error'}`);
  }

  const records: EvidenceRecord[] = [];
  rawRows.forEach((row, idx) => {
    const rec = validateAndNormalizeRow(row, idx, missingFields, errors);
    if (rec) records.push(rec);
  });

  return {
    records,
    summary: {
      filename,
      format,
      totalParsed: rawRows.length,
      validRecords: records.length,
      invalidRecords: rawRows.length - records.length,
      missingFields,
      errors: errors.slice(0, 50),
      timestamp: new Date().toISOString(),
    },
  };
}

function extractHashFromSysmon(hashesField: unknown): { hash: string | null; algo: string | null } {
  if (typeof hashesField !== 'string' || !hashesField.trim()) {
    return { hash: null, algo: null };
  }
  const parts = hashesField.split(',');
  for (const part of parts) {
    const [k, v] = part.split('=').map((s) => s.trim());
    if (k && v) {
      return { algo: k.toLowerCase(), hash: v.toLowerCase() };
    }
  }
  return { hash: null, algo: null };
}

/**
 * Separate adapter for public flat Sysmon JSONL exports (e.g. OTRF Security Datasets).
 * Sysmon does not classify attacks on its own; this adapter maps telemetry fields
 * into the common evidence schema for association diagnostics only.
 */
export function parseSysmonJsonl(
  content: string,
  filename: string,
  caseId = 'otrf-sysmon-audit'
): { records: EvidenceRecord[]; summary: IngestionSummary } {
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const records: EvidenceRecord[] = [];
  const errors: string[] = [];
  const missingFields: Record<string, number> = {};

  lines.forEach((line, idx) => {
    try {
      const ev = JSON.parse(line) as Record<string, unknown>;
      const eventId = ev.EventID ?? ev.event_id;
      if (eventId === undefined) {
        missingFields.EventID = (missingFields.EventID || 0) + 1;
      }
      const { hash, algo } = extractHashFromSysmon(ev.Hashes ?? ev.Hash);
      const guid = ev.ProcessGuid ?? ev.SourceProcessGuid ?? ev.TargetProcessGuid ?? null;
      const image = ev.Image ?? ev.SourceImage ?? ev.TargetImage ?? null;
      const host = String(ev.Hostname ?? ev.Computer ?? 'unknown-host').trim();
      const utcTime = ev.UtcTime ? String(ev.UtcTime).trim() : null;
      const user = ev.User ? String(ev.User).trim() : null;

      records.push({
        record_id: `sysmon-${idx + 1}`,
        case_id: caseId,
        host_id: host,
        source_channel: 'sysmon',
        source_reference: `EventID-${String(eventId ?? 'unknown')}#${idx + 1}`,
        actor_process_guid: guid ? String(guid).trim() : null,
        image_path: image ? String(image).trim() : null,
        content_hash: hash,
        hash_algorithm: algo,
        instance_key: guid ? String(guid).trim() : null,
        object_role: 'process',
        facet: 'IOC',
        polarity: 0,
        strength: 0,
        timestamp: utcTime,
        timezone: utcTime ? 'UTC' : null,
        owner: user,
        event_kind: `sysmon_eid_${String(eventId ?? 'unknown')}`,
      });
    } catch {
      errors.push(`Sysmon JSONL line ${idx + 1}: invalid JSON`);
    }
  });

  return {
    records,
    summary: {
      filename,
      format: 'sysmon_jsonl',
      totalParsed: lines.length,
      validRecords: records.length,
      invalidRecords: lines.length - records.length,
      missingFields,
      errors: errors.slice(0, 50),
      timestamp: new Date().toISOString(),
    },
  };
}
