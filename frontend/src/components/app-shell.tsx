"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import {
  Bell,
  Boxes,
  Bug,
  ClipboardCheck,
  FileText,
  Fingerprint,
  Gauge,
  Layers,
  LogOut,
  Menu,
  Moon,
  ScrollText,
  Settings,
  Wrench,
  Shield,
  ShieldAlert,
  Sun,
  Rocket,
  X,
} from "lucide-react";

import { useAuth } from "@/components/auth";
import { useTheme } from "@/components/providers";
import { api } from "@/lib/api";
import { cn, humanise } from "@/lib/utils";
import { Badge, Button, Select, Spinner } from "@/components/ui/primitives";

const NAV_GROUPS = [
  {
    label: "Overview",
    items: [{ href: "/dashboard", label: "Dashboard", icon: Gauge }],
  },
  {
    label: "Product security",
    items: [
      { href: "/products", label: "Products", icon: Boxes },
      { href: "/sboms", label: "SBOMs", icon: Layers },
      { href: "/remediation", label: "Remediation", icon: Wrench },
      { href: "/releases", label: "Release gate", icon: Rocket },
      { href: "/vulnerabilities", label: "Vulnerabilities", icon: Bug },
      { href: "/assessments", label: "Exploitability", icon: Fingerprint },
      { href: "/vex", label: "VEX statements", icon: ClipboardCheck },
    ],
  },
  {
    label: "Regulatory",
    items: [
      { href: "/compliance", label: "CRA compliance", icon: ScrollText },
      { href: "/incidents", label: "Article 14 incidents", icon: ShieldAlert },
      { href: "/reports", label: "Reporting centre", icon: FileText },
      { href: "/evidence", label: "Evidence vault", icon: Shield },
    ],
  },
  {
    label: "Workspace",
    items: [
      { href: "/notifications", label: "Notifications", icon: Bell },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function RequireAuth({ children }: { children: React.ReactNode }) {
  const { isLoading, isAuthenticated } = useAuth();
  const router = useRouter();

  React.useEffect(() => {
    if (!isLoading && !isAuthenticated) router.replace("/login");
  }, [isLoading, isAuthenticated, router]);

  if (isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Spinner className="h-6 w-6 text-primary" />
      </div>
    );
  }
  if (!isAuthenticated) return null;
  return <>{children}</>;
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { me, organisation, organisations, role, logout, switchOrganisation } = useAuth();
  const { theme, toggle } = useTheme();
  const [mobileOpen, setMobileOpen] = React.useState(false);

  const { data: unread } = useQuery({
    queryKey: ["notifications", "unread"],
    queryFn: () => api.get<{ unread: number }>("/api/v1/notifications/unread-count"),
    refetchInterval: 60_000,
  });

  React.useEffect(() => setMobileOpen(false), [pathname]);

  return (
    <div className="flex min-h-screen bg-background">
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col bg-sidebar text-sidebar-foreground transition-transform lg:static lg:translate-x-0",
          mobileOpen ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-white/10 px-5">
          <Link href="/dashboard" className="flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-slate-950">
              <Shield className="h-4 w-4" strokeWidth={2.5} />
            </span>
            <span className="flex flex-col leading-none">
              <span className="text-sm font-semibold tracking-wide">CRA COMPASS</span>
              <span className="mt-1 text-[10px] uppercase tracking-[0.18em] text-slate-400">Evidence platform</span>
            </span>
          </Link>
          <button className="lg:hidden" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4 scrollbar-thin">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <p className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                {group.label}
              </p>
              <ul className="space-y-0.5">
                {group.items.map((item) => {
                  const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
                  const Icon = item.icon;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        className={cn(
                          "group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] transition-colors",
                          active
                            ? "bg-white/10 font-medium text-white"
                            : "text-slate-400 hover:bg-white/5 hover:text-white",
                        )}
                      >
                        <Icon className="h-4 w-4" />
                        <span className="flex-1">{item.label}</span>
                        {item.href === "/notifications" && unread?.unread ? (
                          <span className="rounded-full bg-sky-500 px-1.5 py-0.5 text-[10px] font-semibold text-slate-950">
                            {unread.unread}
                          </span>
                        ) : null}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="border-t border-white/10 p-3">
          <div className="rounded-md bg-white/5 p-2.5">
            <p className="truncate text-xs font-medium text-white">{me?.user.full_name}</p>
            <p className="truncate text-[11px] text-slate-400">{me?.user.email}</p>
            <div className="mt-2 flex items-center justify-between">
              <Badge className="border-white/10 bg-white/10 text-[10px] text-slate-200">{humanise(role ?? "viewer")}</Badge>
              <button
                onClick={logout}
                className="flex items-center gap-1 text-[11px] text-slate-400 transition-colors hover:text-white"
              >
                <LogOut className="h-3 w-3" /> Sign out
              </button>
            </div>
          </div>
        </div>
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-30 bg-slate-950/60 lg:hidden" onClick={() => setMobileOpen(false)} />
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b bg-background/85 px-4 backdrop-blur lg:px-6">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <Menu className="h-4 w-4" />
          </Button>

          <div className="hidden items-center gap-2 sm:flex">
            <span className="text-[11px] uppercase tracking-wider text-muted-foreground">Organisation</span>
            <Select
              className="h-8 w-56 text-xs"
              value={organisation?.id ?? ""}
              onChange={(event) => switchOrganisation(event.target.value)}
              aria-label="Select organisation"
            >
              {organisations.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </Select>
          </div>

          <div className="ml-auto flex items-center gap-1.5">
            <Link
              href="/notifications"
              className="relative rounded-md p-2 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              aria-label="Notifications"
            >
              <Bell className="h-4 w-4" />
              {unread?.unread ? (
                <span className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-rose-500" />
              ) : null}
            </Link>
            <Button variant="ghost" size="icon" onClick={toggle} aria-label="Toggle colour theme">
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
          </div>
        </header>

        <main className="min-w-0 flex-1 px-4 py-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1400px]">{children}</div>
        </main>

        <footer className="border-t px-4 py-4 text-[11px] text-muted-foreground lg:px-8">
          CRA Compass supports evidence preparation for Regulation (EU) 2024/2847. It is not legal advice and
          does not certify compliance. Public vulnerability sources only; no paid API is required.
        </footer>
      </div>
    </div>
  );
}
