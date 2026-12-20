import {
  AssociationResult,
  AssociationRule,
  ComponentInfo,
  EvidenceRecord,
} from '@/types/forensifuse';

export function normalizeImagePath(
  rawPath: string | null | undefined,
  caseSensitive = false
): string | null {
  if (!rawPath) return null;
  let norm = rawPath.trim().replace(/\\/g, '/').replace(/\/+/g, '/');
  if (!norm) return null;
  if (!caseSensitive) {
    norm = norm.toLowerCase();
  }
  return norm;
}

export class UnionFind {
  private parent: number[];
  private rank: number[];

  constructor(n: number) {
    this.parent = Array.from({ length: n }, (_, i) => i);
    this.rank = new Array(n).fill(0);
  }

  find(x: number): number {
    if (this.parent[x] !== x) {
      this.parent[x] = this.find(this.parent[x]);
    }
    return this.parent[x];
  }

  union(a: number, b: number): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra === rb) return;
    if (this.rank[ra] < this.rank[rb]) {
      this.parent[ra] = rb;
    } else if (this.rank[ra] > this.rank[rb]) {
      this.parent[rb] = ra;
    } else {
      this.parent[rb] = ra;
      this.rank[ra]++;
    }
  }
}

const RULE_LABELS: Record<AssociationRule, string> = {
  image_path: 'Image-Path Grouping',
  content_hash: 'Content-Hash Grouping',
  transitive_path_hash: 'Transitive Path + Hash Union',
  actor_guid: 'Actor Process GUID (Control)',
};

export function runAssociationRule(
  records: EvidenceRecord[],
  rule: AssociationRule,
  caseSensitivePaths = false
): AssociationResult {
  const n = records.length;
  const uf = new UnionFind(n);

  const pathMap = new Map<string, number>();
  const hashMap = new Map<string, number>();
  const instanceMap = new Map<string, number>();
  const guidMap = new Map<string, number>();

  for (let i = 0; i < n; i++) {
    const rec = records[i];
    const scope = `${rec.case_id}::${rec.host_id}`;

    if (rule === 'image_path' || rule === 'transitive_path_hash') {
      const normPath = normalizeImagePath(rec.image_path, caseSensitivePaths);
      if (normPath) {
        const key = `${scope}::path::${normPath}`;
        const prev = pathMap.get(key);
        if (prev !== undefined) {
          uf.union(i, prev);
        } else {
          pathMap.set(key, i);
        }
      }
    }

    if (rule === 'content_hash' || rule === 'transitive_path_hash') {
      if (rec.content_hash && rec.hash_algorithm) {
        const algo = rec.hash_algorithm.trim().toLowerCase();
        const digest = rec.content_hash.trim().toLowerCase();
        if (algo && digest && algo !== 'unknown') {
          const key = `${scope}::hash::${algo}::${digest}`;
          const prev = hashMap.get(key);
          if (prev !== undefined) {
            uf.union(i, prev);
          } else {
            hashMap.set(key, i);
          }
        }
      }
    }

    if (rule === 'transitive_path_hash') {
      if (rec.instance_key) {
        const key = `${scope}::inst::${rec.instance_key.trim()}`;
        const prev = instanceMap.get(key);
        if (prev !== undefined) {
          uf.union(i, prev);
        } else {
          instanceMap.set(key, i);
        }
      }
    }

    if (rule === 'actor_guid') {
      if (rec.actor_process_guid) {
        const key = `${scope}::guid::${rec.actor_process_guid.trim().toLowerCase()}`;
        const prev = guidMap.get(key);
        if (prev !== undefined) {
          uf.union(i, prev);
        } else {
          guidMap.set(key, i);
        }
      }
    }
  }

  const groups = new Map<number, EvidenceRecord[]>();
  for (let i = 0; i < n; i++) {
    const root = uf.find(i);
    const list = groups.get(root);
    if (list) {
      list.push(records[i]);
    } else {
      groups.set(root, [records[i]]);
    }
  }

  const components: ComponentInfo[] = [];
  let mixedGuidComponents = 0;
  let recordsInMixedGuid = 0;
  let recordsWithoutGuid = 0;
  const sizeCounts = new Map<number, number>();

  let idx = 1;
  for (const [, recs] of groups) {
    const guids = new Set<string>();
    let withoutGuid = 0;
    for (const r of recs) {
      if (r.actor_process_guid && r.actor_process_guid.trim() !== '') {
        guids.add(r.actor_process_guid.trim().toLowerCase());
      } else {
        withoutGuid++;
      }
    }
    recordsWithoutGuid += withoutGuid;
    const isMixed = guids.size >= 2;
    if (isMixed) {
      mixedGuidComponents++;
      recordsInMixedGuid += recs.length;
    }

    sizeCounts.set(recs.length, (sizeCounts.get(recs.length) ?? 0) + 1);

    components.push({
      component_id: `comp-${rule}-${idx++}`,
      record_ids: recs.map((r) => r.record_id),
      size: recs.length,
      distinct_guids: Array.from(guids),
      is_mixed_guid: isMixed,
      records_without_guid: withoutGuid,
      case_id: recs[0].case_id,
      host_id: recs[0].host_id,
    });
  }

  const sizeDistribution = Array.from(sizeCounts.entries())
    .map(([size, count]) => ({ size, count }))
    .sort((a, b) => a.size - b.size);

  return {
    rule,
    rule_label: RULE_LABELS[rule],
    total_records: n,
    total_components: components.length,
    mixed_guid_components: mixedGuidComponents,
    records_in_mixed_guid: recordsInMixedGuid,
    records_without_guid: recordsWithoutGuid,
    components,
    size_distribution: sizeDistribution,
    is_control: rule === 'actor_guid',
  };
}

export function runAllAssociationRules(
  records: EvidenceRecord[],
  caseSensitivePaths = false
): Record<AssociationRule, AssociationResult> {
  return {
    image_path: runAssociationRule(records, 'image_path', caseSensitivePaths),
    content_hash: runAssociationRule(records, 'content_hash', caseSensitivePaths),
    transitive_path_hash: runAssociationRule(records, 'transitive_path_hash', caseSensitivePaths),
    actor_guid: runAssociationRule(records, 'actor_guid', caseSensitivePaths),
  };
}
