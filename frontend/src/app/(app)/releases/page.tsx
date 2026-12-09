"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Rocket } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Page, ReleaseAssessment, ReleasePolicy } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Field,
  Input,
  Select,
} from "@/components/ui/primitives";
import {
  Table,
  TableBody,
  TableCell,
  TableEmpty,
  TableHead,
  TableHeader,
  TableRow,
  TableSkeleton,
} from "@/components/ui/table";
import { ErrorState, PageHeader, Pagination, StatCard } from "@/components/ui/states";

const STATUSES = ["blocked", "ready", "ready_with_accepted_risks", "approved", "pending_assessment"];

const STATUS_TONE: Record<string, "success" | "warning" | "danger" | "default"> = {
  approved: "success",
  ready: "success",
  ready_with_accepted_risks: "warning",
  blocked: "danger",
  pending_assessment: "default",
};

export default function ReleasesPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [status, setStatus] = React.useState("");

  const listing = useQuery({
    queryKey: ["release-assessments", page, status],
    queryFn: () =>
      api.get<Page<ReleaseAssessment>>("/api/v1/release-assessments", {
        page,
        page_size: 20,
        status: status || undefined,
      }),
  });

  const policies = useQuery({
    queryKey: ["release-policies"],
    queryFn: () => api.get<ReleasePolicy[]>("/api/v1/release-policies"),
  });

  const updatePolicy = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Partial<ReleasePolicy> }) =>
      api.patch<ReleasePolicy>(`/api/v1/release-policies/${id}`, body),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["release-policies"] });
      toast.success("Policy updated");
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const items = listing.data?.items ?? [];
  const blocked = items.filter((item) => item.status === "blocked").length;
  const approved = items.filter((item) => item.status === "approved").length;
  const policy = policies.data?.find((row) => row.is_default) ?? policies.data?.[0];

  const [draft, setDraft] = React.useState<Partial<ReleasePolicy> | null>(null);
  const thresholds = { ...(policy ?? {}), ...(draft ?? {}) } as ReleasePolicy | Record<string, never>;
  const dirty = draft !== null;

  const savePolicy = () => {
    if (!policy || !draft) return;
    updatePolicy.mutate(
      { id: policy.id, body: { ...policy, ...draft } },
      { onSuccess: () => setDraft(null) },
    );
  };

  return (
    <div>
      <PageHeader
        eyebrow="Product security lifecycle"
        title="Release gate"
        description="Every release decision, the checks behind it and the human who approved it."
      />

      <Alert tone="info" title="Internal engineering control">
        Thresholds are configured by your organisation. A blocked release is not a legal finding, and an approved
        release is not a declaration of conformity under Regulation (EU) 2024/2847.
      </Alert>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <StatCard label="Assessments on this page" value={items.length} />
        <StatCard label="Blocked" value={blocked} tone={blocked ? "danger" : "default"} />
        <StatCard label="Approved" value={approved} tone="success" />
      </div>

      <Card className="mt-4">
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2">
            <Rocket className="h-4 w-4" /> Release history
          </CardTitle>
          <Select
            className="w-48"
            value={status}
            onChange={(event) => {
              setStatus(event.target.value);
              setPage(1);
            }}
          >
            <option value="">All statuses</option>
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {humanise(value)}
              </option>
            ))}
          </Select>
        </CardHeader>
        <CardContent>
          {listing.error ? (
            <ErrorState message={errorMessage(listing.error)} onRetry={() => listing.refetch()} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Product</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Decision</TableHead>
                  <TableHead>Summary</TableHead>
                  <TableHead>Evaluated</TableHead>
                  <TableHead>Approved</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {listing.isLoading ? (
                  <TableSkeleton rows={6} columns={6} />
                ) : items.length === 0 ? (
                  <TableEmpty
                    colSpan={6}
                    message="No release has been assessed yet. Open a product and run the gate from its release tab."
                  />
                ) : (
                  items.map((row) => (
                    <TableRow key={row.id}>
                      <TableCell>
                        <Link className="font-medium hover:underline" href={`/products/${row.product_id}`}>
                          {row.product_name ?? row.product_id}
                        </Link>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{row.product_version}</TableCell>
                      <TableCell>
                        <Badge tone={STATUS_TONE[row.status] ?? "default"}>{humanise(row.status)}</Badge>
                      </TableCell>
                      <TableCell className="max-w-md text-xs text-muted-foreground">{row.summary}</TableCell>
                      <TableCell className="text-xs">{formatDateTime(row.created_at)}</TableCell>
                      <TableCell className="text-xs">
                        {row.approved_at ? formatDateTime(row.approved_at) : "—"}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
          {listing.data ? (
            <Pagination
              page={listing.data.page}
              pages={listing.data.pages}
              total={listing.data.total}
              pageSize={listing.data.page_size}
              onPage={setPage}
            />
          ) : null}
        </CardContent>
      </Card>

      <Card className="mt-4">
        <CardHeader>
          <CardTitle>Default policy</CardTitle>
          <p className="text-xs text-muted-foreground">
            Applied when a product does not name a policy. Changes take effect on the next evaluation; existing
            assessments keep the thresholds they were evaluated against.
          </p>
        </CardHeader>
        <CardContent className="space-y-3">
          {policy ? (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Field label="Max open critical">
                <Input
                  type="number"
                  min={0}
                  value={thresholds.max_critical ?? 0}
                  disabled={!can("compliance:write")}
                  onChange={(event) => setDraft({ ...draft, max_critical: Number(event.target.value) })}
                />
              </Field>
              <Field label="Max open high">
                <Input
                  type="number"
                  min={0}
                  value={thresholds.max_high ?? 0}
                  disabled={!can("compliance:write")}
                  onChange={(event) => setDraft({ ...draft, max_high: Number(event.target.value) })}
                />
              </Field>
              <Field label="Max known exploited">
                <Input
                  type="number"
                  min={0}
                  value={thresholds.max_kev ?? 0}
                  disabled={!can("compliance:write")}
                  onChange={(event) => setDraft({ ...draft, max_kev: Number(event.target.value) })}
                />
              </Field>
              <Field label="Min CRA coverage %">
                <Input
                  type="number"
                  min={0}
                  max={100}
                  value={thresholds.min_requirement_coverage ?? 0}
                  disabled={!can("compliance:write")}
                  onChange={(event) =>
                    setDraft({ ...draft, min_requirement_coverage: Number(event.target.value) })
                  }
                />
              </Field>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">Loading policy…</p>
          )}
          {!can("compliance:write") ? (
            <p className="text-xs text-muted-foreground">Read-only: your role cannot change the policy.</p>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <Button size="sm" onClick={savePolicy} disabled={!dirty || updatePolicy.isPending}>
                {updatePolicy.isPending ? "Saving…" : "Save policy"}
              </Button>
              {dirty ? (
                <Button size="sm" variant="ghost" onClick={() => setDraft(null)}>
                  Discard
                </Button>
              ) : null}
              <p className="text-xs text-muted-foreground">
                Each change is written to the audit trail with your name.
              </p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
