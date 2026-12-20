# ForensiFuse — Confidence-Calibrated Cross-Tool Digital Evidence Corroboration

**ForensiFuse** is a Next.js (App Router) + TypeScript web application implementing the research methodology from the IEEE paper *ForensiFuse: A Confidence-Calibrated Framework for Cross-Tool Digital Evidence Corroboration*.

## Features

- **Overview Dashboard**: Live metrics and Recharts visualizations computed from the active investigation state, plus built-in demonstration mode.
- **Evidence Ingestion**: JSON, JSONL, CSV, manual entry, and a separate audit-only **Public Flat Sysmon JSONL Adapter**.
- **Association Engine**: Four case-local, host-scoped grouping rules (Image-path, Content-hash, Transitive path+hash union, and Actor Process GUID control) with Union-Find connected components and mixed-GUID diagnostics.
- **Evidence Fusion Engine**: Geometric redundancy discounting ($w_i = \delta^{r_i}$), supporting vs. refuting totals, explainable evidence trace, and side-by-side comparators (Naive, Max/group, ESS, Grouped/Ungrouped Dempster, Global Yager).
- **Mismatch Review**: Conservative attribute comparator (Hash 0.4, Owner 0.3, Timestamp 0.2) with differing-instance guard and optional shrinkage ($\rho_{\max}$).
- **Synthetic Generators & Calibration**: Deterministic Generator A and Generator B with 9 stress conditions, 60/20/20 split, L2 logistic calibration, Brier score, ECE, Log-loss, ROC-AUC, and reliability diagrams.
- **Investigation Reports**: PDF export (`jsPDF`), normalized JSON export, and association CSV export.

## Architecture

- `app/` — Next.js App Router pages and stateless API routes (`/api/analyze`, `/api/synthetic`)
- `components/` — Modular UI views (`Sidebar`, `OverviewDashboard`, `IngestionModule`, `AssociationModule`, `FusionModule`, `CalibrationModule`, `MismatchModule`, `ReportsModule`, `MethodologyModule`)
- `lib/` — Pure TypeScript mathematical engines (`parsers/`, `association/`, `fusion/`, `mismatch/`, `synthetic/`, `calibration/`, `metrics/`)
- `types/` — Shared TypeScript interfaces (`forensifuse.ts`)
- `data/` — Built-in sample investigation and clearly labeled paper reference tables
- `tests/` — Deterministic Vitest unit tests

## Installation & Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

## Testing

```bash
npx vitest run
```

## Production Build

```bash
npm run build
npm start
```

## Environment Variables

No environment variables or secrets are required. All computation runs statelessly in TypeScript and Next.js API routes, with browser `sessionStorage` used for demo state persistence.

## GitHub & Vercel Deployment

1. Push this repository to GitHub (`git add . && git commit -m "Initial ForensiFuse build" && git push`).
2. Import the repository in [Vercel](https://vercel.com/new).
3. Framework preset: **Next.js**. Leave build command as `npm run build` and output directory as `.next`.
4. Deploy.

## Known Limitations

- Native Autopsy and Volatility 3 importers are future integrations and are not implemented.
- Mixed-GUID diagnostics measure process-identity consistency, not adjudicated linkage accuracy.
- Synthetic evaluation metrics do not establish real-world forensic accuracy or probability of guilt.
