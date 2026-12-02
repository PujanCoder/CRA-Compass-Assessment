"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { BadgeCheck, RefreshCw, Wrench } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import { formatDateTime, humanise } from "@/lib/utils";
import { Button, Card, CardContent, CardHeader, CardTitle, Select } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { Disclaimer, ErrorState, PageHeader, Pagination, SeverityBadge, StatCard, StatusBadge } from "@/components/ui/states";

type Task = {
  id: string;
  product_id: string;
  vulnerability_id: string;
  title: string;
  guidance: string;
  action: string;
  status: string;
  priority: string;
  recommended_version: string | null;
  installed_version: string | null;
  source_url: string | null;
  due_date: string | null;
  verified_at: string | null;
  verification_note: string | null;
  created_at: string;
};

type Listing = {
  items: Task[];
  total: number;
  page: number;
  page_size: number;
  counts: Record<string, number>;
};

const STATUSES = ["open", "in_progress", "blocked", "resolved", "verified", "accepted_risk", "withdrawn"];

export default function RemediationPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [status, setStatus] = React.useState("");

  const listing = useQuery({
    queryKey: ["remediation", page, status],
    queryFn: () =>
      api.get<Listing>("/api/v1/remediation", { page, page_size: 20, status: status || undefined }),
  });

  const update = useMutation({
    mutationFn: ({ id, value }: { id: string; value: string }) =>
      api.patch(`/api/v1/remediation/${id}`, { status: value }),
    onSuccess: async () => {
      toast.success("Remediation task updated");
      await queryClient.invalidateQueries({ queryKey: ["remediation"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const verify = useMutation({
    mutationFn: (id: string) => api.post<{ resolved: boolean; reason: string }>(`/api/v1/remediation/${id}/verify`),
    onSuccess: async (result) => {
      const notify = result.resolved ? toast.success : toast.warning;
      notify(result.resolved ? "Verified against the newest SBOM" : `Not resolved (${humanise(result.reason)})`);
      await queryClient.invalidateQueries({ queryKey: ["remediation"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const counts = listing.data?.counts ?? {};
  const total = listing.data?.total ?? 0;
  const pageSize = listing.data?.page_size ?? 20;
  const pages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div>
      <PageHeader
        eyebrow="Remediation"
        title="Remediation work"
        description="Tracked fixes for findings that warrant action: known-exploited, critical and high findings, and any finding with a published fix."
        actions={
          <Button variant="outline" onClick={() => listing.refetch()}>
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Open" value={counts.open ?? 0} tone={(counts.open ?? 0) > 0 ? "warning" : "default"} icon={<Wrench className="h-4 w-4" />} />
        <StatCard label="In progress" value={counts.in_progress ?? 0} />
        <StatCard label="Verified fixed" value={counts.verified ?? 0} tone="success" icon={<BadgeCheck className="h-4 w-4" />} />
        <StatCard label="Accepted risk" value={counts.accepted_risk ?? 0} />
      </div>

      <Card className="mt-4">
        <CardHeader className="flex-row items-center justify-between gap-3">
          <CardTitle>Tasks</CardTitle>
          <div className="w-40">
            <Select
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(1);
              }}
              aria-label="Filter by status"
            >
              <option value="">All statuses</option>
              {STATUSES.map((value) => (
                <option key={value} value={value}>
                  {humanise(value)}
                </option>
              ))}
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {listing.isError ? (
            <ErrorState message={errorMessage(listing.error)} onRetry={() => listing.refetch()} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Finding</TableHead>
                  <TableHead>Priority</TableHead>
                  <TableHead>Fix</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {listing.isLoading ? (
                  <TableSkeleton rows={6} columns={6} />
                ) : (listing.data?.items.length ?? 0) === 0 ? (
                  <TableEmpty colSpan={6} message="No remediation tasks. They are created when a sync finds actionable findings." />
                ) : (
                  listing.data?.items.map((task) => (
                    <TableRow key={task.id}>
                      <TableCell>
                        <div className="max-w-md">
                          <p className="truncate text-xs font-medium">{task.title}</p>
                          <p className="truncate text-[11px] text-muted-foreground">{task.guidance}</p>
                          <Link href={`/vulnerabilities/${task.vulnerability_id}`} className="text-[10px] text-primary hover:underline">
                            Open finding →
                          </Link>
                        </div>
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={task.priority} />
                      </TableCell>
                      <TableCell className="text-xs">
                        {task.recommended_version ? (
                          <span className="rounded-full border px-2 py-0.5 text-[11px]">{task.recommended_version}</span>
                        ) : (
                          <span className="text-muted-foreground">mitigation</span>
                        )}
                        {task.installed_version ? (
                          <p className="mt-0.5 text-[10px] text-muted-foreground">installed {task.installed_version}</p>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={task.status} />
                        {task.verification_note ? (
                          <p className="mt-0.5 max-w-[14rem] truncate text-[10px] text-muted-foreground">{task.verification_note}</p>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-[11px] text-muted-foreground">{formatDateTime(task.created_at)}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Select
                            value={task.status}
                            onChange={(event) => update.mutate({ id: task.id, value: event.target.value })}
                            className="h-7 w-32 text-[11px]"
                            aria-label={`Status for ${task.title}`}
                            disabled={!can("product:write")}
                          >
                            {STATUSES.map((value) => (
                              <option key={value} value={value}>
                                {humanise(value)}
                              </option>
                            ))}
                          </Select>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => verify.mutate(task.id)}
                            loading={verify.isPending && verify.variables === task.id}
                            disabled={!can("product:write")}
                          >
                            Verify
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
          {listing.data ? (
            <Pagination page={page} pages={pages} total={total} pageSize={pageSize} onPage={setPage} />
          ) : null}
        </CardContent>
      </Card>

      <div className="mt-4">
        <Disclaimer>
          Verification compares the installed component version in the newest SBOM with the advisory&apos;s
          fixed version using an ecosystem-aware comparator. A verified task means the version is at or above
          the fix or the component was removed — it does not prove the product is unaffected elsewhere.
        </Disclaimer>
      </div>
    </div>
  );
}
