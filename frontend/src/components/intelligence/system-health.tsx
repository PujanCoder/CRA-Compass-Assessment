"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Activity, Play, RefreshCw } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import { cn, formatDateTime, humanise, relativeTime } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ErrorState, StatCard } from "@/components/ui/states";

type SourceHealth = {
  source: string;
  available: boolean;
  stale: boolean;
  fetched_at: string | null;
  message: string | null;
  cached_entries: number;
};

type SchedulerState = {
  enabled: boolean;
  running: boolean;
  interval_minutes: number;
  startup_delay_seconds: number;
  batch_products: number;
  ticks: number;
  failures: number;
  last_tick_at: string | null;
  last_result: Record<string, unknown> | null;
};

type Job = {
  id: string;
  kind: string;
  status: string;
  progress: number | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  result: Record<string, unknown> | null;
};

export function SystemHealth() {
  const { can } = useAuth();
  const queryClient = useQueryClient();

  const sources = useQuery({
    queryKey: ["system", "sources"],
    queryFn: () =>
      api.get<{ offline_mode: boolean; sources: SourceHealth[] }>("/api/v1/system/sources/health"),
    refetchInterval: 60_000,
  });

  const scheduler = useQuery({
    queryKey: ["system", "scheduler"],
    queryFn: () => api.get<{ scheduler: SchedulerState; jobs: Job[] }>("/api/v1/system/scheduler"),
    refetchInterval: 30_000,
  });

  const runSync = useMutation({
    mutationFn: () => api.post<{ status?: string; skipped?: string; synced?: number; job_id?: string }>("/api/v1/system/sync/run"),
    onSuccess: async (result) => {
      if (result.skipped) toast.warning(`Sync skipped: ${humanise(result.skipped)}`);
      else toast.success("Sync cycle queued");
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const state = scheduler.data?.scheduler;
  const healthy = (sources.data?.sources ?? []).filter((item) => item.available && !item.stale).length;
  const total = sources.data?.sources.length ?? 0;

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <StatCard
          label="Background sync"
          value={state?.enabled ? "Enabled" : "Disabled"}
          hint={state ? `Every ${state.interval_minutes} min · ${state.ticks} tick(s)` : "—"}
          tone={state?.enabled ? "success" : "default"}
        />
        <StatCard
          label="Offline mode"
          value={sources.data?.offline_mode ? "On" : "Off"}
          hint="Offline mode serves cached intelligence only"
        />
        <StatCard
          label="Sources fresh"
          value={`${healthy}/${total}`}
          hint="Not stale, last request succeeded"
          tone={healthy < total ? "warning" : "success"}
        />
      </div>

      <Card>
        <CardHeader className="flex-row items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-4 w-4" /> Intelligence sources
            </CardTitle>
            <p className="text-xs text-muted-foreground">
              Freshness comes from the local cache and the last request, not from the vendor.
            </p>
          </div>
          <div className="flex gap-1">
            <Button variant="outline" size="sm" onClick={() => sources.refetch()} loading={sources.isFetching}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </Button>
            {can("vulnerability:sync") ? (
              <Button size="sm" onClick={() => runSync.mutate()} loading={runSync.isPending}>
                <Play className="h-3.5 w-3.5" /> Run sync now
              </Button>
            ) : null}
          </div>
        </CardHeader>
        <CardContent>
          {sources.isError ? (
            <ErrorState message={errorMessage(sources.error)} onRetry={() => sources.refetch()} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Source</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Last request</TableHead>
                  <TableHead>Cache</TableHead>
                  <TableHead>Detail</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sources.isLoading ? (
                  <TableEmpty colSpan={5} message="Loading source health…" />
                ) : total === 0 ? (
                  <TableEmpty colSpan={5} message="No source activity recorded yet." />
                ) : (
                  sources.data?.sources.map((source) => (
                    <TableRow key={source.source}>
                      <TableCell className="text-xs font-medium uppercase">{source.source}</TableCell>
                      <TableCell>
                        <Badge tone={source.available ? (source.stale ? "warning" : "success") : "danger"}>
                          {source.available ? (source.stale ? "stale" : "ok") : "unavailable"}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-[11px] text-muted-foreground">
                        {source.fetched_at ? (
                          <>
                            {formatDateTime(source.fetched_at)}
                            <span className="block text-[10px]">{relativeTime(source.fetched_at)}</span>
                          </>
                        ) : (
                          "never"
                        )}
                      </TableCell>
                      <TableCell className="text-[11px] tabular-nums">{source.cached_entries}</TableCell>
                      <TableCell className={cn("max-w-sm truncate text-[11px] text-muted-foreground")}>
                        {source.message ?? "—"}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
          {state && state.failures > 0 ? (
            <div className="mt-3">
              <Alert tone="warning">
                {state.failures} scheduler failure(s) recorded. Last run:{" "}
                {state.last_result ? JSON.stringify(state.last_result) : "—"}
              </Alert>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent background jobs</CardTitle>
          <p className="text-xs text-muted-foreground">
            Sync cycles are recorded in the database, so a restart does not lose history.
          </p>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Kind</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Finished</TableHead>
                <TableHead>Result</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(scheduler.data?.jobs.length ?? 0) === 0 ? (
                <TableEmpty colSpan={5} message="No background job has run yet." />
              ) : (
                scheduler.data?.jobs.map((job) => (
                  <TableRow key={job.id}>
                    <TableCell className="text-xs">{humanise(job.kind)}</TableCell>
                    <TableCell>
                      <Badge tone={job.status === "succeeded" ? "success" : job.status === "failed" ? "danger" : "outline"}>
                        {job.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{formatDateTime(job.started_at)}</TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">{formatDateTime(job.finished_at)}</TableCell>
                    <TableCell className="max-w-xs truncate text-[11px] text-muted-foreground">
                      {job.error ?? (job.result ? JSON.stringify(job.result) : "—")}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
