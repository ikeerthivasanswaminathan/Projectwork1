'use client';

import React from 'react';
import {
  LayoutDashboard,
  Upload,
  Network,
  Scale,
  LineChart,
  AlertTriangle,
  FileText,
  BookOpen,
  ShieldCheck,
  Menu,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';

export type NavSection =
  | 'overview'
  | 'ingestion'
  | 'association'
  | 'fusion'
  | 'calibration'
  | 'mismatch'
  | 'reports'
  | 'methodology';

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'ingestion', label: 'Evidence Ingestion', icon: Upload },
  { id: 'association', label: 'Association Analysis', icon: Network },
  { id: 'fusion', label: 'Evidence Fusion', icon: Scale },
  { id: 'calibration', label: 'Calibration & Evaluation', icon: LineChart },
  { id: 'mismatch', label: 'Mismatch Review', icon: AlertTriangle },
  { id: 'reports', label: 'Investigation Reports', icon: FileText },
  { id: 'methodology', label: 'Methodology', icon: BookOpen },
];

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  mismatchCount: number;
  mobileOpen: boolean;
  onToggleMobile: () => void;
}

export function Sidebar({
  active,
  onSelect,
  mismatchCount,
  mobileOpen,
  onToggleMobile,
}: SidebarProps) {
  return (
    <>
      <button
        type="button"
        onClick={onToggleMobile}
        className="lg:hidden fixed top-3 left-3 z-50 p-2 rounded-md bg-slate-900 border border-slate-700 text-slate-200"
        aria-label="Toggle navigation"
      >
        {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
      </button>

      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 w-64 bg-[#0F172A] border-r border-slate-800 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        )}
      >
        <div className="px-5 py-5 border-b border-slate-800 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-wide text-slate-100">ForensiFuse</div>
            <div className="text-[11px] text-slate-400">Evidence Corroboration</div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = active === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelect(item.id);
                  if (mobileOpen) onToggleMobile();
                }}
                className={cn(
                  'w-full flex items-center justify-between px-3 py-2.5 rounded-md text-sm font-medium transition-colors',
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                )}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={cn('w-4 h-4', isActive ? 'text-cyan-400' : 'text-slate-500')} />
                  {item.label}
                </span>
                {item.id === 'mismatch' && mismatchCount > 0 && (
                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                    {mismatchCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-[11px] text-slate-500 space-y-1">
          <div className="font-medium text-slate-400">IEEE Research Implementation</div>
          <div>Stateless Vercel-ready TS engine</div>
        </div>
      </aside>
    </>
  );
}
