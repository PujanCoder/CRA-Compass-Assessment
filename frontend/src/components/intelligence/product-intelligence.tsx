"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Crosshair, Radar, RefreshCw, ShieldAlert, Upload } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Progress } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Disclaimer, EmptyState, ErrorState, LoadingPanel, StatCard } from "@/components/ui/states";

type RiskFactor = {
  key: string;
  label: string;
  weight: number;
  fraction: number;
  contribution: number;
  evidence: string;
};

type FindingRisk = {
  vulnerability_id: string;
  canonical_id: string;
  score: number;
  band: string;
  factors: RiskFactor[];
  actions: string[];
};

type ProductRisk = {
  product_id: string;
  score: number;
  band: string;
  model: string;
  counts: { findings: number; critical: number; high: number; kev: number; unresolved_assessments: number };
  explanation: string[];
  recommendations: string[];
  findings: FindingRisk[];
  computed_at: string;
};

type HistoryPoint = { score: number; band: string; trigger: string; computed_at: string };

type AttackSurface = {
  sbom_id: string | null;
  internet_exposed: boolean;
  summary: {
    components: number;
    entry_points: number;
    data_stores: number;
    external_services: number;
    components_with_findings: number;
    hypothetical_paths: number;
  };
  entry_points: { name: string; version: string | null; kind: string; findings: number; classification_basis: string }[];
  paths: {
    entry: string;
    components: string[];
    terminal: string;
    findings: number;
    highest_severity: string | null;
    path_type: string;
    basis: string;
  }[];
  note: string;
};

type ReachabilityResult = {
  files_scanned: number;
  files_parsed: number;
  imported_components: { name: string; imported: boolean; import_files: string[]; called_symbols: string[] }[];
  assessments_updated: number;
  evidence_id: string;
  semgrep: { ran: boolean; reason?: string };
};

const bandTone: Record<string, string> = {
  critical: "bg-rose-500/10 text-rose-500 border-rose-500/30",
  high: "bg-orange-500/10 text-orange-500 border-orange-500/30",
  medium: "bg-amber-500/10 text-amber-500 border-amber-500/30",
  low: "bg-sky-500/10 text-sky-500 border-sky-500/30",
  info: "bg-slate-500/10 text-slate-500 border-slate-500/30",
};

export function ProductIntelligence({ productId, canWrite }: { productId: string; canWrite: boolean }) {
  const queryClient = useQueryClient();
  const [file, setFile] = React.useState<File | null>(null);
  const [reachResult, setReachResult] = React.useState<ReachabilityResult | null>(null);

  const risk = useQuery({
    queryKey: ["product", productId, "risk"],
    queryFn: () => api.get<ProductRisk>(`/api/v1/products/${productId}/risk`),
  });

  const history = useQuery({
    queryKey: ["product", productId, "risk-history"],
    queryFn: () => api.get<{ history: HistoryPoint[] }>(`/api/v1/products/${productId}/risk/history`, { limit: 20 }),
  });

  const surface = useQuery({
    queryKey: ["product", productId, "attack-surface"],
    queryFn: () => api.get<AttackSurface>(`/api/v1/products/${productId}/attack-surface`),
  });

  const recompute = useMutation({
    mutationFn: () => api.post(`/api/v1/products/${productId}/risk/recompute`),
    onSuccess: async () => {
      toast.success("Risk snapshot recorded");
      await queryClient.invalidateQueries({ queryKey: ["product", productId] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const analyse = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Choose a ZIP archive of the product source");
      const form = new FormData();
      form.append("file", file);
      return api.upload<ReachabilityResult>(`/api/v1/products/${productId}/reachability`, form);
    },
    onSuccess: async (result) => {
      setReachResult(result);
      toast.success(`Analysed ${result.files_scanned} file(s); ${result.assessments_updated} assessment(s) updated`);
      await queryClient.invalidateQueries({ queryKey: ["product", productId] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  if (risk.isLoading || surface.isLoading) return <LoadingPanel rows={5} />;
  if (risk.isError || !risk.data) {
    return <ErrorState message={errorMessage(risk.error)} onRetry={() => risk.refetch()} />;
  }

  const data = risk.data;
  const trend = history.data?.history ?? [];
  const maxTrend = Math.max(100, ...trend.map((point) => point.score));

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Contextual risk"
          value={
            <span className="flex items-baseline gap-2">
              {data.score.toFixed(1)}
              <span className={cn("rounded-full border px-2 py-0.5 text-[10px] uppercase", bandTone[data.band])}>{data.band}</span>
            </span>
          }
          hint="0–100 priority score, not CVSS"
          tone={data.band === "critical" ? "danger" : data.band === "high" ? "warning" : "default"}
        />
        <StatCard
          label="Open findings"
          value={data.counts.findings}
          hint={`${data.counts.critical} in critical band · ${data.counts.high} in high band`}
        />
        <StatCard label="Known exploited" value={data.counts.kev} tone={data.counts.kev ? "danger" : "default"} hint="CISA KEV matches" />
        <StatCard label="Unresolved assessments" value={data.counts.unresolved_assessments} tone={data.counts.unresolved_assessments ? "warning" : "default"} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Why this score</CardTitle>
              <p className="text-xs text-muted-foreground">Model {data.model}; every point is attributable.</p>
            </div>
            {canWrite ? (
              <Button variant="outline" size="sm" onClick={() => recompute.mutate()} loading={recompute.isPending}>
                <RefreshCw className="h-3.5 w-3.5" /> Snapshot
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            <ul className="space-y-1 text-xs text-muted-foreground">
              {data.explanation.map((line) => (
                <li key={line}>• {line}</li>
              ))}
            </ul>
            {data.recommendations.length > 0 ? (
              <div className="rounded-md border px-3 py-2">
                <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Recommended actions</p>
                <ul className="mt-1 space-y-1 text-xs">
                  {data.recommendations.map((action) => (
                    <li key={action}>• {action}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div>
              <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">Top findings</p>
              {data.findings.length === 0 ? (
                <p className="text-xs text-muted-foreground">No open findings. Keep the SBOM current.</p>
              ) : (
                <div className="space-y-2">
                  {data.findings.slice(0, 5).map((finding) => (
                    <details key={finding.vulnerability_id} className="rounded-md border px-3 py-2">
                      <summary className="flex cursor-pointer items-center justify-between gap-2 text-xs">
                        <span className="flex items-center gap-2">
                          <Link href={`/vulnerabilities/${finding.vulnerability_id}`} className="font-medium hover:underline">
                            {finding.canonical_id}
                          </Link>
                          <span className={cn("rounded-full border px-1.5 py-0.5 text-[10px] uppercase", bandTone[finding.band])}>
                            {finding.band}
                          </span>
                        </span>
                        <span className="tabular-nums text-muted-foreground">{finding.score.toFixed(1)}</span>
                      </summary>
                      <div className="mt-2 space-y-1">
                        {finding.factors
                          .filter((factor) => factor.weight !== 0)
                          .map((factor) => (
                            <div key={factor.key} className="grid grid-cols-[1fr_auto] gap-2 text-[11px]">
                              <span className="text-muted-foreground">
                                {factor.label} <span className="opacity-60">({factor.evidence})</span>
                              </span>
                              <span className={cn("tabular-nums", factor.contribution < 0 ? "text-emerald-500" : "")}>
                                {factor.contribution > 0 ? "+" : ""}
                                {factor.contribution.toFixed(1)}
                              </span>
                            </div>
                          ))}
                      </div>
                    </details>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Risk history</CardTitle>
            <p className="text-xs text-muted-foreground">Stored snapshots, newest last.</p>
          </CardHeader>
          <CardContent>
            {trend.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">
                No snapshots yet. Run a sync or press Snapshot.
              </p>
            ) : (
              <div className="space-y-2">
                {trend.map((point) => (
                  <div key={point.computed_at} className="flex items-center gap-2 text-[11px]">
                    <span className="w-24 shrink-0 text-muted-foreground">
                      {new Date(point.computed_at).toLocaleDateString()}
                    </span>
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn("h-full rounded-full", point.band === "critical" ? "bg-rose-500" : point.band === "high" ? "bg-orange-500" : "bg-sky-500")}
                        style={{ width: `${Math.min(100, (point.score / maxTrend) * 100)}%` }}
                      />
                    </div>
                    <span className="w-10 text-right tabular-nums">{point.score.toFixed(0)}</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Crosshair className="h-4 w-4" /> Attack surface
            </CardTitle>
            <p className="text-xs text-muted-foreground">
              Entry points are classified from component names; paths are hypotheses, not demonstrated attacks.
            </p>
          </CardHeader>
          <CardContent className="space-y-3">
            {surface.isError || !surface.data ? (
              <ErrorState message={errorMessage(surface.error)} onRetry={() => surface.refetch()} />
            ) : surface.data.sbom_id === null ? (
              <EmptyState title="No SBOM" description="Upload an SBOM to build the component inventory." icon={<Radar className="h-5 w-5" />} />
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded-md border px-2 py-1.5">
                    <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Entry points</p>
                    <p className="text-lg font-semibold tabular-nums">{surface.data.summary.entry_points}</p>
                  </div>
                  <div className="rounded-md border px-2 py-1.5">
                    <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Hypothetical paths</p>
                    <p className="text-lg font-semibold tabular-nums">{surface.data.summary.hypothetical_paths}</p>
                  </div>
                </div>
                <div>
                  <p className="mb-1 text-[11px] uppercase tracking-wider text-muted-foreground">Classified entry points</p>
                  <div className="flex flex-wrap gap-1">
                    {surface.data.entry_points.slice(0, 12).map((entry) => (
                      <Badge key={entry.name} tone="outline">
                        {entry.name}
                        {entry.version ? ` ${entry.version}` : ""}
                        {entry.findings ? ` · ${entry.findings}` : ""}
                      </Badge>
                    ))}
                    {surface.data.entry_points.length === 0 ? (
                      <span className="text-xs text-muted-foreground">None identified by the heuristic table.</span>
                    ) : null}
                  </div>
                </div>
                {surface.data.paths.length > 0 ? (
                  <div className="space-y-1.5">
                    <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Candidate paths</p>
                    {surface.data.paths.slice(0, 5).map((path, index) => (
                      <div key={`${path.entry}-${path.terminal}-${index}`} className="rounded-md border px-2 py-1.5 text-[11px]">
                        <p className="font-medium">
                          {path.components.join(" → ")}
                        </p>
                        <p className="text-muted-foreground">
                          {path.findings} finding(s){path.highest_severity ? `, highest ${path.highest_severity}` : ""} · {path.path_type}
                        </p>
                      </div>
                    ))}
                  </div>
                ) : null}
                <Disclaimer>{surface.data.note}</Disclaimer>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4" /> Reachability evidence
            </CardTitle>
            <p className="text-xs text-muted-foreground">
              Upload product source (ZIP) to record import and call evidence against the newest SBOM.
            </p>
          </CardHeader>
          <CardContent className="space-y-3">
            <input
              type="file"
              accept=".zip,application/zip"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              className="block w-full text-xs file:mr-2 file:rounded-md file:border file:bg-muted file:px-2 file:py-1 file:text-xs"
              aria-label="Product source archive"
            />
            <Button
              size="sm"
              onClick={() => analyse.mutate()}
              loading={analyse.isPending}
              disabled={!canWrite || !file}
            >
              <Upload className="h-3.5 w-3.5" /> Analyse source
            </Button>
            {!canWrite ? <p className="text-[11px] text-muted-foreground">Your role cannot run analyses.</p> : null}
            {reachResult ? (
              <div className="space-y-2 rounded-md border px-3 py-2 text-xs">
                <p>
                  {reachResult.files_scanned} file(s) scanned, {reachResult.files_parsed} parsed ·{" "}
                  {reachResult.assessments_updated} assessment(s) updated
                </p>
                <p className="text-muted-foreground">
                  Semgrep: {reachResult.semgrep.ran ? "ran" : reachResult.semgrep.reason ?? "not run"}
                </p>
                {reachResult.imported_components.length === 0 ? (
                  <p className="text-muted-foreground">No SBOM component was imported by the uploaded source.</p>
                ) : (
                  <ul className="space-y-1">
                    {reachResult.imported_components.slice(0, 10).map((item) => (
                      <li key={item.name} className="flex items-center justify-between gap-2">
                        <span className="font-medium">{item.name}</span>
                        <span className="text-muted-foreground">
                          {item.called_symbols.length > 0 ? `${item.called_symbols.length} call site(s)` : "imported only"}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <p className="text-[10px] text-muted-foreground">Evidence {reachResult.evidence_id}</p>
                <Alert tone="info">
                  Import evidence raises reachability to static call path. Absence of an import is not proof of
                  safety: dynamic imports and reflection are not detected.
                </Alert>
              </div>
            ) : null}
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Evidence level</TableHead>
                  <TableHead>Meaning</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow>
                  <TableCell className="text-xs">Dependency presence</TableCell>
                  <TableCell className="text-xs text-muted-foreground">Component is in the SBOM</TableCell>
                </TableRow>
                <TableRow>
                  <TableCell className="text-xs">Static call path</TableCell>
                  <TableCell className="text-xs text-muted-foreground">Source imports the module (and calls it)</TableCell>
                </TableRow>
                <TableRow>
                  <TableCell className="text-xs">Runtime evidence</TableCell>
                  <TableCell className="text-xs text-muted-foreground">Not collected by this platform</TableCell>
                </TableRow>
              </TableBody>
            </Table>
            <Progress value={Math.min(100, reachResult ? reachResult.assessments_updated * 20 : 0)} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
