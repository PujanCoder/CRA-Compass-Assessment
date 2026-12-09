"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  Activity,
  AlertOctagon,
  Boxes,
  Bug,
  CalendarClock,
  FileWarning,
  Layers,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { HorizontalBars, SeverityDonut, TrendArea } from "@/components/charts";
import { AssistantPanel } from "@/components/intelligence/assistant-panel";
import { LiveEventFeed } from "@/components/intelligence/live-events";
import { useAuth } from "@/components/auth";
import { errorMessage, api } from "@/lib/api";
import type { DashboardOverview } from "@/lib/types";
import { formatDateTime, humanise, relativeTime } from "@/lib/utils";
import { Alert, Button, Card, CardContent, CardHeader, CardTitle, Progress } from "@/components/ui/primitives";
import {
  Disclaimer,
  EmptyState,
  ErrorState,
  LoadingPanel,
  PageHeader,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from "@/components/ui/states";

export default function DashboardPage() {
  const { me } = useAuth();
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["dashboard", "overview"],
    queryFn: () => api.get<DashboardOverview>("/api/v1/dashboard/overview"),
  });

  const seed = useMutation({
    mutationFn: () => api.post("/api/v1/demo/seed"),
    onSuccess: async () => {
      toast.success("Demo product and SBOM created. Run a vulnerability sync next.");
      await queryClient.invalidateQueries();
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Security overview" description="Loading organisation posture…" />
        <LoadingPanel rows={6} />
      </div>
    );
  }
  if (isError || !data) {
    return <ErrorState message={errorMessage(error)} onRetry={() => refetch()} />;
  }

  const empty = data.totals.products === 0;
  const severityBars = Object.entries(data.severity_distribution).map(([label, value]) => ({ label, value }));

  return (
    <div>
      <PageHeader
        eyebrow={me?.organisation?.name ?? "Organisation"}
        title="Security overview"
        description="Live figures from your organisation's products, SBOMs, assessments and incidents. No demo numbers are used here."
        actions={
          <>
            <Button variant="outline" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
            <Link href="/products">
              <Button>
                <Boxes className="h-4 w-4" /> Add product
              </Button>
            </Link>
          </>
        }
      />

      {empty ? (
        <div className="mb-6">
          <EmptyState
            title="No products yet"
            description="Create a product and attach an SBOM to start correlating vulnerability intelligence. You can also seed an explicitly labelled demo product."
            icon={<Boxes className="h-5 w-5" />}
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Link href="/products">
                  <Button>Create product</Button>
                </Link>
                <Button variant="outline" onClick={() => seed.mutate()} loading={seed.isPending}>
                  <Sparkles className="h-4 w-4" /> Seed demo data
                </Button>
              </div>
            }
          />
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Products" value={data.totals.products} hint={`${data.totals.active_products} active`} icon={<Boxes className="h-4 w-4" />} />
        <StatCard label="SBOMs" value={data.totals.sboms} hint={`${data.totals.components.toLocaleString()} components`} icon={<Layers className="h-4 w-4" />} />
        <StatCard label="Vulnerabilities" value={data.totals.vulnerabilities} hint={`${data.totals.known_exploited} known exploited`} tone={data.totals.known_exploited ? "danger" : "default"} icon={<Bug className="h-4 w-4" />} />
        <StatCard label="Open incidents" value={data.totals.open_incidents} hint={`${data.totals.reports_in_progress} reports in progress`} tone={data.totals.open_incidents ? "warning" : "default"} icon={<FileWarning className="h-4 w-4" />} />
      </div>

      <div className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Critical findings" value={data.severity_distribution.critical ?? 0} tone="danger" />
        <StatCard label="High findings" value={data.severity_distribution.high ?? 0} tone="warning" />
        <StatCard label="Unresolved assessments" value={data.totals.unresolved_assessments} hint={`${data.totals.pending_reviews} awaiting review`} />
        <StatCard label="Evidence records" value={data.totals.evidence_records} hint={`${data.evidence.verification_rate}% verified`} tone="success" icon={<ShieldCheck className="h-4 w-4" />} />
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>New findings by week</CardTitle>
            <p className="text-xs text-muted-foreground">First association of each vulnerability, last 12 weeks.</p>
          </CardHeader>
          <CardContent>
            <TrendArea data={data.trend} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Severity distribution</CardTitle>
            <p className="text-xs text-muted-foreground">Distinct vulnerabilities associated with products.</p>
          </CardHeader>
          <CardContent>
            <SeverityDonut data={data.severity_distribution} />
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Live security events</CardTitle>
            <p className="text-xs text-muted-foreground">
              Streamed from the durable event log; reconnects replay missed events.
            </p>
          </CardHeader>
          <CardContent>
            <LiveEventFeed />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Ask CRA Compass</CardTitle>
            <p className="text-xs text-muted-foreground">
              Deterministic answers grounded in this organisation&apos;s records.
            </p>
          </CardHeader>
          <CardContent>
            <AssistantPanel />
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>Remediation progress</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-baseline justify-between">
              <span className="text-2xl font-semibold tabular-nums">{data.remediation.progress_percent}%</span>
              <span className="text-xs text-muted-foreground">
                {data.remediation.resolved} of {data.remediation.total_matches} findings resolved
              </span>
            </div>
            <Progress value={data.remediation.progress_percent} />
            <p className="text-[11px] text-muted-foreground">
              A finding is resolved when a reviewer approves a not-affected decision or the component is
              removed in a later SBOM.
            </p>
            <div className="pt-1">
              <p className="mb-2 text-[11px] uppercase tracking-wider text-muted-foreground">Findings by severity</p>
              <HorizontalBars data={severityBars} />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Reporting deadlines</CardTitle>
            <p className="text-xs text-muted-foreground">Article 14 clocks for open incidents.</p>
          </CardHeader>
          <CardContent>
            {data.upcoming_deadlines.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">No open reporting deadlines.</p>
            ) : (
              <ul className="space-y-2.5">
                {data.upcoming_deadlines.map((deadline) => (
                  <li key={`${deadline.incident_id}-${deadline.stage}`} className="rounded-md border px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <Link
                        href={`/incidents/${deadline.incident_id}`}
                        className="truncate text-xs font-medium hover:underline"
                      >
                        {deadline.reference}
                      </Link>
                      <StatusBadge status={deadline.state} />
                    </div>
                    <p className="mt-1 truncate text-[11px] text-muted-foreground">{deadline.label}</p>
                    <p className="text-[11px] text-muted-foreground">
                      Due {formatDateTime(deadline.due_at)} · {relativeTime(deadline.due_at)}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Data freshness</CardTitle>
            <p className="text-xs text-muted-foreground">Last successful retrieval per source.</p>
          </CardHeader>
          <CardContent>
            {data.data_freshness.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">
                No source synchronised yet. Run a vulnerability sync from an SBOM.
              </p>
            ) : (
              <ul className="space-y-2">
                {data.data_freshness.map((source) => (
                  <li key={source.source} className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium uppercase">{source.source}</span>
                    <span className="text-muted-foreground">
                      {source.last_success_at ? formatDateTime(source.last_success_at) : "never"}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-4 space-y-2">
              <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Evidence completeness</p>
              <Progress value={data.evidence.verification_rate} />
              <p className="text-[11px] text-muted-foreground">
                {data.evidence.verified} verified · {data.evidence.tampered} tampered ·{" "}
                {data.evidence.total - data.evidence.verified - data.evidence.tampered} unverified
              </p>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Products by exposure</CardTitle>
            <p className="text-xs text-muted-foreground">Highest finding counts across your portfolio.</p>
          </CardHeader>
          <CardContent className="p-0">
            {data.top_products.length === 0 ? (
              <p className="px-5 py-10 text-center text-xs text-muted-foreground">No products yet.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-[11px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-5 py-2 text-left font-semibold">Product</th>
                    <th className="px-3 py-2 text-left font-semibold">Version</th>
                    <th className="px-3 py-2 text-right font-semibold">Critical</th>
                    <th className="px-5 py-2 text-right font-semibold">Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_products
                    .slice()
                    .sort((a, b) => b.critical - a.critical || b.vulnerabilities - a.vulnerabilities)
                    .slice(0, 8)
                    .map((product) => (
                      <tr key={product.id} className="border-b last:border-0 hover:bg-muted/40">
                        <td className="px-5 py-2.5">
                          <Link href={`/products/${product.id}`} className="font-medium hover:underline">
                            {product.name}
                          </Link>
                        </td>
                        <td className="px-3 py-2.5 text-muted-foreground">{product.version}</td>
                        <td className="px-3 py-2.5 text-right tabular-nums">
                          {product.critical > 0 ? <SeverityBadge severity="critical" /> : "0"}
                        </td>
                        <td className="px-5 py-2.5 text-right tabular-nums">{product.vulnerabilities}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Assessment & VEX posture</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div>
              <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">VEX statements</p>
              {Object.keys(data.vex).length === 0 ? (
                <p className="text-xs text-muted-foreground">None issued.</p>
              ) : (
                <ul className="space-y-1">
                  {Object.entries(data.vex).map(([status, count]) => (
                    <li key={status} className="flex items-center justify-between text-xs">
                      <StatusBadge status={status} />
                      <span className="tabular-nums">{count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">CRA mappings</p>
              {Object.keys(data.compliance).length === 0 ? (
                <p className="text-xs text-muted-foreground">No requirements assessed.</p>
              ) : (
                <ul className="space-y-1">
                  {Object.entries(data.compliance).map(([status, count]) => (
                    <li key={status} className="flex items-center justify-between text-xs">
                      <StatusBadge status={status} />
                      <span className="tabular-nums">{count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div className="flex items-center gap-2 rounded-md border px-3 py-2 text-[11px] text-muted-foreground">
              <Activity className="h-3.5 w-3.5" />
              AI assistance: {data.ai_enabled ? "enabled (local)" : "disabled — all analysis is deterministic"}
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 space-y-2">
        <Alert tone="info" title="How to read these numbers">
          Figures are computed per request from your organisation&apos;s records. A vulnerability appearing here
          means a component association exists; it does not by itself mean the product is exploitable.
          Assessments state what the evidence supports.
        </Alert>
        <Disclaimer>
          CRA Compass prepares regulatory evidence. It does not certify compliance with Regulation (EU)
          2024/2847 and does not determine whether an incident is reportable.
        </Disclaimer>
      </div>

      {!empty && data.totals.sboms === 0 ? (
        <div className="mt-4">
          <Alert tone="warning" title="No SBOM yet">
            Upload or generate an SBOM to start vulnerability correlation.{" "}
            <Link href="/sboms" className="font-medium underline">
              Go to SBOMs
            </Link>
          </Alert>
        </div>
      ) : null}
    </div>
  );
}
