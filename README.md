# ForensiFuse — Confidence-Calibrated Cross-Tool Digital Evidence Corroboration

**ForensiFuse** is a Next.js (App Router) + TypeScript web application for cross-tool digital evidence ingestion, association analysis, redundancy-aware evidence fusion, mismatch auditing, and probability calibration.

## Live Demo

- **Vercel Deployment:** *Pending — add your deployed Vercel URL here (and in GitHub About → Website) once imported on Vercel.*

## System Architecture

![ForensiFuse System Architecture](docs/architecture.jpg)

## Dashboard Screenshots

### Overview Dashboard
![ForensiFuse Overview Dashboard](docs/screenshots/overview.png)

### Evidence Ingestion
![ForensiFuse Evidence Ingestion](docs/screenshots/ingestion.png)

### Association Analysis
![ForensiFuse Association Analysis](docs/screenshots/association.png)

### Evidence Fusion
![ForensiFuse Evidence Fusion](docs/screenshots/fusion.png)

### Calibration & Evaluation
![ForensiFuse Calibration and Evaluation](docs/screenshots/calibration.png)

### Mismatch Review
![ForensiFuse Mismatch Review](docs/screenshots/mismatch.png)

### Settings
![ForensiFuse Settings](docs/screenshots/settings.png)

## Features

- **Overview Dashboard**: Live KPIs and Recharts visualizations computed directly from the active investigation state.
- **Evidence Ingestion**:
  - Drag-and-drop and file upload for **Standard Schema** (`JSON`, `JSONL`, `CSV`), **Sysmon JSONL** (flat and nested `Event.System` / `Event.EventData`, prioritizing `SHA-256`), and **Volatility 3 JSON** (`pslist`, `psscan`, `pstree`, `netscan`, `netstat`, `malfind`).
  - **Append mode**, raw paste importer, complete **Manual Evidence Entry** form (all schema fields), and per-row deletion.
  - Downloadable read-only **Windows Live Evidence Collector** (`public/scripts/collect-windows-evidence.ps1`) capturing running processes, SHA-256 executable hashes, active TCP connections, and recent Sysmon Operational events into a `.jsonl` file.
- **Association Engine**: Four case-local, host-scoped grouping rules (`image_path`, `content_hash`, `transitive_path_hash`, and `actor_guid` control) with Union-Find connected components and mixed-GUID diagnostics.
- **Evidence Fusion Engine**: Geometric redundancy discounting (`w_i = delta^r_i`), supporting vs. refuting totals, explainable per-record trace, and side-by-side comparators (Naive, Max/group, ESS, Grouped/Ungrouped Dempster, Global Yager).
- **Mismatch Review**: Conservative attribute comparator (Hash `0.4`, Owner `0.3`, Timestamp `0.2`) with differing-instance guard and optional shrinkage (`rho_max`).
- **Calibration & Evaluation**: Deterministic synthetic generators A and B with 60/20/20 dev/cal/test split, L2 logistic calibration, Brier score, ECE, Log-loss, ROC-AUC, and reliability diagrams.
- **Settings**: Configurable investigation metadata, association rule, POSIX path sensitivity, `delta`, `rho_max`, bias `b`, execution mode (client-side local TS or `POST /api/analyze`), `sessionStorage` save/restore toggle, synthetic evaluation defaults, and PDF report options.
- **Investigation Reports**: Multi-page PDF export (`jsPDF`) with optional mismatch flags and evidence trace, plus normalized JSON and association CSV exports.

## Research Results (IEEE Paper)

The tables below reproduce the published reference results from *ForensiFuse: A Confidence-Calibrated Framework for Cross-Tool Digital Evidence Corroboration* (reported separately from live app uploads).

### Table I — OTRF Sysmon Association Benchmark

Reported across 8 public OTRF laboratory captures (`6,775` imported Sysmon events):

| Rule | Components | Mixed-GUID Components | Records in Mixed-GUID |
| :--- | ---: | ---: | ---: |
| Image path | 2,482 | 13 | 2,823 |
| Content hash | 6,246 | 146 | 650 |
| Path + hash union | 2,460 | 13 | 3,436 |
| Process GUID (control) | 185 | 0 | 0 |

### Table II — Generator A IID Synthetic Evaluation

Mean ± SD across 20 dataset seeds (`6,000` scenarios each, 60/20/20 split):

| Method | Brier ↓ | ECE ↓ | Log-loss ↓ | Raw AUC ↑ |
| :--- | :---: | :---: | :---: | :---: |
| Fixed prior 0.5 | 0.2500 ± 0.0000 | 0.0048 ± 0.0030 | 0.6931 ± 0.0000 | 0.5000 ± 0.0000 |
| Naive | 0.0969 ± 0.0039 | 0.0323 ± 0.0038 | 0.3171 ± 0.0119 | 0.9398 ± 0.0047 |
| Geometric (0.5; no penalty) | 0.0662 ± 0.0032 | 0.0205 ± 0.0026 | 0.2186 ± 0.0102 | 0.9708 ± 0.0029 |
| Maximum/group | 0.0642 ± 0.0031 | 0.0189 ± 0.0036 | 0.2121 ± 0.0098 | 0.9723 ± 0.0028 |
| ESS-style discount | 0.0661 ± 0.0032 | 0.0207 ± 0.0030 | 0.2182 ± 0.0101 | 0.9711 ± 0.0029 |
| Grouped Dempster | 0.0657 ± 0.0031 | 0.0224 ± 0.0046 | 0.2161 ± 0.0098 | 0.9718 ± 0.0027 |
| LR groups + calibration | 0.0631 ± 0.0031 | 0.0206 ± 0.0031 | 0.2087 ± 0.0097 | 0.9736 ± 0.0027 |

## Limitations

- Native **Autopsy** binary/database importers and raw **Volatility 3** memory-image acquisition are not implemented (the app accepts Volatility 3 JSON plugin exports).
- Mixed-GUID diagnostics measure **process-identity consistency**, not adjudicated linkage accuracy.
- Mismatch flags represent **candidate attribute inconsistencies**, not proven factual contradictions.
- Synthetic evaluation metrics do **not** establish real-world forensic accuracy, attack-detection performance, or probability of guilt.
- Browser-based deployments cannot directly read remote hard disks or live RAM; use the included read-only Windows collector script on the target host and upload the resulting `.jsonl` file.
- `coupled_entities` in the synthetic stress selector is currently identical to `iid`, and `lr_groups` scoring is evaluated inside the synthetic calibration pipeline rather than on live ad-hoc investigations.

## Repository Layout

- `app/` — Next.js App Router UI (`page.tsx`) and stateless API routes (`/api/analyze`, `/api/synthetic`)
- `components/` — Modular client views (`Sidebar`, `OverviewDashboard`, `IngestionModule`, `AssociationModule`, `FusionModule`, `CalibrationModule`, `MismatchModule`, `ReportsModule`, `MethodologyModule`, `SettingsModule`)
- `lib/` — Pure TypeScript engines (`parsers/`, `association/`, `fusion/`, `mismatch/`, `synthetic/`, `calibration/`, `metrics/`)
- `public/scripts/` — Downloadable read-only Windows collector script (`collect-windows-evidence.ps1`)
- `types/` — Shared TypeScript interfaces (`forensifuse.ts`)
- `data/` — Built-in demonstration investigation (`sampleInvestigation.ts`)
- `tests/` — Vitest unit tests (`forensifuse.test.ts`)

## Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

## Testing & Verification

```bash
npx tsc --noEmit
npx vitest run
npm run lint
npm run build
```

## Collecting Live Windows Artifacts

Download `collect-windows-evidence.ps1` from the **Evidence Ingestion** page (or `public/scripts/collect-windows-evidence.ps1`) and run it on the affected Windows host (Administrator recommended for full paths, owners, and Sysmon logs):

```powershell
powershell -ExecutionPolicy Bypass -File .\collect-windows-evidence.ps1
```

Upload the generated `.jsonl` file in **Evidence Ingestion → Standard Schema**.

## Environment Variables

No environment variables or secrets are required.

## Vercel Deployment

1. Import `[https://github.com/ikeerthivasanswaminathan/Projectwork1](https://github.com/ikeerthivasanswaminathan/Projectwork1)` in [Vercel](https://vercel.com/new).
2. Framework preset: **Next.js** (keep build command `npm run build` and output directory `.next`).
3. Leave Environment Variables empty and click **Deploy**.
