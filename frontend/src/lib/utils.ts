import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(value?: string | null, options?: Intl.DateTimeFormatOptions) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("en-GB", {
    dateStyle: "medium",
    timeStyle: options?.timeStyle ?? undefined,
    ...options,
  }).format(date);
}

export function formatDateTime(value?: string | null) {
  return formatDate(value, { dateStyle: "medium", timeStyle: "short" });
}

export function relativeTime(value?: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  const diffMs = date.getTime() - Date.now();
  const abs = Math.abs(diffMs);
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000000],
    ["month", 2592000000],
    ["week", 604800000],
    ["day", 86400000],
    ["hour", 3600000],
    ["minute", 60000],
  ];
  const formatter = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  for (const [unit, ms] of units) {
    if (abs >= ms) return formatter.format(Math.round(diffMs / ms), unit);
  }
  return formatter.format(Math.round(diffMs / 1000), "second");
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "none", "unknown"] as const;

export const severityStyles: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  high: "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  low: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  none: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  unknown: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
};

export const statusStyles: Record<string, string> = {
  confirmed_affected: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  potentially_affected: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  not_affected: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  under_investigation: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  insufficient_evidence: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  pending: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  approved: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  rejected: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  changes_requested: "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30",
  draft: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  in_review: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  submitted: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  superseded: "bg-slate-500/15 text-slate-500 border-slate-500/30",
  open: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  investigating: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  contained: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  reporting: "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/30",
  closed: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  compliant: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  partially_compliant: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  non_compliant: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  in_progress: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  not_assessed: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  not_applicable: "bg-slate-500/15 text-slate-500 border-slate-500/30",
  verified: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  unverified: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  tampered: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  overdue: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30",
  due_soon: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  upcoming: "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30",
  not_started: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  active: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  archived: "bg-slate-500/15 text-slate-500 border-slate-500/30",
};

export function humanise(value?: string | null) {
  if (!value) return "—";
  return value.replace(/_/g, " ").replace(/\b\w/g, (character) => character.toUpperCase());
}

export function percent(value?: number | null, digits = 1) {
  if (value === null || value === undefined) return "—";
  return `${value.toFixed(digits)}%`;
}
