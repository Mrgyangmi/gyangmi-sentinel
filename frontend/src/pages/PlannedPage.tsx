import { Construction } from "lucide-react";
import type { NavItem } from "../lib/navigation";
import { PageHeader } from "../components/ui";

/** Shown for modules that are designed but not implemented yet. No data is faked here. */
export function PlannedPage({ item }: { item: NavItem }) {
  return (
    <div>
      <PageHeader title={item.label} description={item.summary} />
      <div className="flex flex-col items-center gap-3 rounded-lg border border-dashed border-slate-700 p-12 text-center">
        <Construction className="h-8 w-8 text-amber-400" aria-hidden />
        <p className="font-medium text-slate-200">Planned for Phase {item.phase}</p>
        <p className="max-w-md text-sm text-slate-400">
          This module is designed in the technical blueprint but not implemented yet. No data is
          shown until it is connected to real backend records.
        </p>
      </div>
    </div>
  );
}
