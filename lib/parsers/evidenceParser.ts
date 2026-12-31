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

const HASH_PRIORITY = ['sha256', 'sha1', 'md5', 'imphash'];

function extractHashFromSysmon(hashesField: unknown): { hash: string | null; algo: string | null } {
  if (typeof hashesField !== 'string' || !hashesField.trim()) {
    return { hash: null, algo: null };
  }
  const found: Record<string, string> = {};
  const parts = hashesField.split(',');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const k = part.slice(0, eqIdx).trim().toLowerCase();
    const v = part.slice(eqIdx + 1).trim().toLowerCase();
    if (k && v) {
      found[k] = v;
    }
  }
  for (const preferred of HASH_PRIORITY) {
    if (found[preferred]) {
      return { algo: preferred, hash: found[preferred] };
    }
  }
  const firstKey = Object.keys(found)[0];
  return firstKey ? { algo: firstKey, hash: found[firstKey] } : { hash: null, algo: null };
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function unwrapSysmonEvent(raw: Record<string, unknown>): {
  eventId: unknown;
  host: string;
  utcTime: string | null;
  guid: string | null;
  image: string | null;
  hashes: unknown;
  user: string | null;
} {
  // Handle nested Windows Event JSONL ({ Event: { System: ..., EventData: ... } })
  const nestedEvent = asRecord(raw.Event);
  const sys = asRecord(nestedEvent?.System ?? raw.System);
  const data = asRecord(nestedEvent?.EventData ?? raw.EventData);

  const eventId =
    raw.EventID ?? raw.event_id ?? sys?.EventID ?? (asRecord(sys?.EventID)?.['#text'] ?? undefined);

  const hostRaw = raw.Hostname ?? raw.Computer ?? sys?.Computer ?? 'unknown-host';
  const host = String(hostRaw).trim() || 'unknown-host';

  const timeCreated = asRecord(sys?.TimeCreated);
  const timeAttrs = asRecord(timeCreated?.['#attributes']);
  const timeRaw =
    raw.UtcTime ??
    data?.UtcTime ??
    timeAttrs?.SystemTime ??
    timeCreated?.SystemTime ??
    null;
  const utcTime = timeRaw ? String(timeRaw).trim() : null;

  const guidRaw =
    raw.ProcessGuid ??
    raw.SourceProcessGuid ??
    raw.TargetProcessGuid ??
    data?.ProcessGuid ??
    data?.SourceProcessGuid ??
    data?.TargetProcessGuid ??
    null;
  const guid = guidRaw ? String(guidRaw).trim() : null;

  const imageRaw =
    raw.Image ??
    raw.SourceImage ??
    raw.TargetImage ??
    data?.Image ??
    data?.SourceImage ??
    data?.TargetImage ??
    null;
  const image = imageRaw ? String(imageRaw).trim() : null;

  const hashes = raw.Hashes ?? raw.Hash ?? data?.Hashes ?? data?.Hash ?? null;

  const userRaw = raw.User ?? data?.User ?? null;
  const user = userRaw ? String(userRaw).trim() : null;

  return { eventId, host, utcTime, guid, image, hashes, user };
}

function mapSysmonEventMeta(eventId: unknown): { facet: Facet; object_role: string } {
  const num = Number(eventId);
  if (num === 3) return { facet: 'NET', object_role: 'network_socket' };
  if (num === 11 || num === 15) return { facet: 'DROP', object_role: 'file' };
  if (num === 8 || num === 10) return { facet: 'MEM', object_role: 'memory_region' };
  if (num === 12 || num === 13 || num === 14) return { facet: 'IOC', object_role: 'registry' };
  return { facet: 'IOC', object_role: 'process' };
}

/**
 * Adapter for flat or nested Sysmon JSONL exports (e.g., OTRF Security Datasets,
 * PowerShell WinEvent exports, or EVTX-to-JSONL conversions).
 * Sysmon telemetry is neutral by default (polarity 0, strength 0).
 */
export function parseSysmonJsonl(
  content: string,
  filename: string,
  caseId = 'sysmon-import'
): { records: EvidenceRecord[]; summary: IngestionSummary } {
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const records: EvidenceRecord[] = [];
  const errors: string[] = [];
  const missingFields: Record<string, number> = {};

  lines.forEach((line, idx) => {
    try {
      const ev = JSON.parse(line) as Record<string, unknown>;
      const { eventId, host, utcTime, guid, image, hashes, user } = unwrapSysmonEvent(ev);
      if (eventId === undefined) {
        missingFields.EventID = (missingFields.EventID || 0) + 1;
      }
      if (!guid) {
        missingFields.ProcessGuid = (missingFields.ProcessGuid || 0) + 1;
      }
      const { hash, algo } = extractHashFromSysmon(hashes);
      const { facet, object_role } = mapSysmonEventMeta(eventId);

      records.push({
        record_id: `sysmon-${idx + 1}`,
        case_id: caseId,
        host_id: host,
        source_channel: 'sysmon',
        source_reference: `EventID-${String(eventId ?? 'unknown')}#${idx + 1}`,
        actor_process_guid: guid,
        image_path: image,
        content_hash: hash,
        hash_algorithm: algo,
        instance_key: guid,
        object_role,
        facet,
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

/**
 * Adapter for Volatility 3 JSON plugin outputs (pslist, psscan, pstree, netscan, netstat, malfind).
 * Accepts an array of row objects or an object containing a "rows"/"data" array.
 */
export function parseVolatilityJson(
  content: string,
  filename: string,
  caseId = 'volatility-import',
  hostId = 'memory-image'
): { records: EvidenceRecord[]; summary: IngestionSummary } {
  const records: EvidenceRecord[] = [];
  const errors: string[] = [];
  const missingFields: Record<string, number> = {};
  let rows: Record<string, unknown>[] = [];

  try {
    const parsed = JSON.parse(content);
    if (Array.isArray(parsed)) {
      rows = parsed.filter((r): r is Record<string, unknown> => asRecord(r) !== null);
    } else {
      const obj = asRecord(parsed);
      if (obj && Array.isArray(obj.rows)) {
        rows = obj.rows.filter((r): r is Record<string, unknown> => asRecord(r) !== null);
      } else if (obj && Array.isArray(obj.data)) {
        rows = obj.data.filter((r): r is Record<string, unknown> => asRecord(r) !== null);
      } else if (obj) {
        const firstArray = Object.values(obj).find((v) => Array.isArray(v));
        if (Array.isArray(firstArray)) {
          rows = firstArray.filter((r): r is Record<string, unknown> => asRecord(r) !== null);
        } else {
          errors.push('Volatility JSON must be an array of rows or an object with a rows/data array.');
        }
      } else {
        errors.push('Volatility JSON root must be an array or object.');
      }
    }
  } catch (err) {
    errors.push(`Volatility JSON parse error: ${err instanceof Error ? err.message : 'Unknown error'}`);
  }

  const pickStr = (row: Record<string, unknown>, keys: string[]): string | null => {
    for (const k of keys) {
      const v = row[k];
      if (v !== undefined && v !== null) {
        const s = String(v).trim();
        if (s !== '' && s.toLowerCase() !== 'n/a' && s.toLowerCase() !== 'null') return s;
      }
    }
    return null;
  };

  rows.forEach((row, idx) => {
    const isNet =
      row.LocalAddr !== undefined ||
      row.ForeignAddr !== undefined ||
      row.ForeignPort !== undefined ||
      row.LocalPort !== undefined;
    const isMalfind =
      row.Protection !== undefined || row.Hexdump !== undefined || row.Disasm !== undefined;

    const pid = pickStr(row, ['PID', 'pid', 'Pid']);
    const procName = pickStr(row, ['ImageFileName', 'Process', 'Owner', 'Name', 'name']);
    const createTime = pickStr(row, ['CreateTime', 'Created', 'Timestamp', 'timestamp']);
    const owner = pickStr(row, ['Owner', 'User', 'owner']);
    const instanceKey = pid ? `pid-${pid}${createTime ? `-${createTime}` : ''}` : null;
    if (!pid) {
      missingFields.PID = (missingFields.PID || 0) + 1;
    }

    if (isMalfind) {
      const prot = pickStr(row, ['Protection']) ?? '';
      const isRwx = /EXECUTE_READWRITE|RWX/i.test(prot);
      records.push({
        record_id: `vol-mal-${idx + 1}`,
        case_id: caseId,
        host_id: hostId,
        source_channel: 'memory',
        source_reference: `vol_malfind_pid_${pid ?? 'unknown'}#${idx + 1}`,
        actor_process_guid: instanceKey,
        image_path: procName,
        content_hash: null,
        hash_algorithm: null,
        instance_key: instanceKey,
        object_role: 'memory_region',
        facet: 'MEM',
        polarity: isRwx ? 1 : 0,
        strength: isRwx ? 1.0 : 0,
        timestamp: createTime,
        timezone: createTime ? 'UTC' : null,
        owner,
        event_kind: 'memory_anomaly',
      });
      return;
    }

    if (isNet) {
      const foreignAddr = pickStr(row, ['ForeignAddr']) ?? '';
      const foreignPort = pickStr(row, ['ForeignPort']) ?? '';
      const proto = pickStr(row, ['Proto']) ?? 'net';
      records.push({
        record_id: `vol-net-${idx + 1}`,
        case_id: caseId,
        host_id: hostId,
        source_channel: 'memory',
        source_reference: `vol_netscan_${proto}_${foreignAddr}:${foreignPort}#${idx + 1}`,
        actor_process_guid: instanceKey,
        image_path: procName,
        content_hash: null,
        hash_algorithm: null,
        instance_key: instanceKey,
        object_role: 'network_socket',
        facet: 'NET',
        polarity: 0,
        strength: 0,
        timestamp: createTime,
        timezone: createTime ? 'UTC' : null,
        owner,
        event_kind: 'network_connect',
      });
      return;
    }

    // Default: pslist / pstree / psscan
    records.push({
      record_id: `vol-proc-${idx + 1}`,
      case_id: caseId,
      host_id: hostId,
      source_channel: 'memory',
      source_reference: `vol_pslist_pid_${pid ?? 'unknown'}#${idx + 1}`,
      actor_process_guid: instanceKey,
      image_path: procName,
      content_hash: null,
      hash_algorithm: null,
      instance_key: instanceKey,
      object_role: 'process',
      facet: 'IOC',
      polarity: 0,
      strength: 0,
      timestamp: createTime,
      timezone: createTime ? 'UTC' : null,
      owner,
      event_kind: 'process_list',
    });
  });

  return {
    records,
    summary: {
      filename,
      format: 'volatility_json',
      totalParsed: rows.length,
      validRecords: records.length,
      invalidRecords: rows.length - records.length,
      missingFields,
      errors: errors.slice(0, 50),
      timestamp: new Date().toISOString(),
    },
  };
}
