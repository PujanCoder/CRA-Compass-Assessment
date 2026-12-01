"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CheckCircle2, Search, ShieldQuestion } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Assessment, Page, Product } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader, Pagination, StatusBadge, Tabs } from "@/components/ui/states";

const STATUSES = [
  "confirmed_affected",
  "potentially_affected",
  "under_investigation",
  "insufficient_evidence",
  "not_affected",
] as const;
const REACHABILITY = ["unknown", "dependency_presence", "static_call_path", "runtime_evidence", "manual_assessment"] as const;

export default function AssessmentsPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [debounced, setDebounced] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("");
  const [reviewFilter, setReviewFilter] = React.useState("pending");
  const [productFilter, setProductFilter] = React.useState("");
  const [selected, setSelected] = React.useState<Assessment | null>(null);
  const [form, setForm] = React.useState({
    status: "potentially_affected",
    confidence: "medium",
    reachability: "dependency_presence",
    reasoning: "",
    analyst_notes: "",
  });

  React.useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const assessments = useQuery({
    queryKey: ["assessments", page, debounced, statusFilter, reviewFilter, productFilter],
    queryFn: () =>
      api.get<Page<Assessment>>("/api/v1/assessments", {
        page,
        page_size: 25,
        q: debounced || undefined,
        status: statusFilter || undefined,
        review_status: reviewFilter || undefined,
        product_id: productFilter || undefined,
      }),
  });

  const openEditor = (assessment: Assessment) => {
    setSelected(assessment);
    setForm({
      status: assessment.status,
      confidence: assessment.confidence,
      reachability: assessment.reachability,
      reasoning: assessment.reasoning,
      analyst_notes: assessment.analyst_notes ?? "",
    });
  };

  const update = useMutation({
    mutationFn: () =>
      api.patch<Assessment>(`/api/v1/assessments/${selected?.id}`, {
        status: form.status,
        confidence: form.confidence,
        reachability: form.reachability,
        reasoning: form.reasoning,
        analyst_notes: form.analyst_notes,
      }),
    onSuccess: async () => {
      toast.success("Assessment updated");
      setSelected(null);
      await queryClient.invalidateQueries({ queryKey: ["assessments"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const review = useMutation({
    mutationFn: ({ id, decision, comment }: { id: string; decision: string; comment: string }) =>
      api.post(`/api/v1/assessments/${id}/review`, { decision, comment }),
    onSuccess: async () => {
      toast.success("Review recorded");
      setSelected(null);
      await queryClient.invalidateQueries({ queryKey: ["assessments"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Differentiator"
        title="Exploitability assessments"
        description="A scanner finding is not automatically an exploitable vulnerability. Each assessment records the evidence, the confidence and the reachability basis."
      />

      <div className="mb-4 space-y-3">
        <div className="flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder="Search by CVE or summary"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                setPage(1);
              }}
              aria-label="Search assessments"
            />
          </div>
          <Select
            className="sm:w-52"
            value={statusFilter}
            onChange={(event) => {
              setStatusFilter(event.target.value);
              setPage(1);
            }}
            aria-label="Filter by status"
          >
            <option value="">All statuses</option>
            {STATUSES.map((status) => (
              <option key={status} value={status}>
                {humanise(status)}
              </option>
            ))}
          </Select>
          <Select
            className="sm:w-52"
            value={productFilter}
            onChange={(event) => {
              setProductFilter(event.target.value);
              setPage(1);
            }}
            aria-label="Filter by product"
          >
            <option value="">All products</option>
            {(products.data?.items ?? []).map((product) => (
              <option key={product.id} value={product.id}>
                {product.name}
              </option>
            ))}
          </Select>
        </div>
        <Tabs<string>
          value={reviewFilter}
          onChange={(value) => {
            setReviewFilter(value);
            setPage(1);
          }}
          options={[
            { value: "pending", label: "Awaiting review" },
            { value: "approved", label: "Approved" },
            { value: "rejected", label: "Rejected" },
            { value: "", label: "All" },
          ]}
          className="w-fit"
        />
      </div>

      {assessments.isError ? (
        <ErrorState message={errorMessage(assessments.error)} onRetry={() => assessments.refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Vulnerability</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Confidence</TableHead>
                <TableHead>Reachability</TableHead>
                <TableHead>Review</TableHead>
                <TableHead>Assessed</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {assessments.isLoading ? (
                <TableSkeleton rows={8} columns={7} />
              ) : assessments.data && assessments.data.items.length > 0 ? (
                assessments.data.items.map((assessment) => (
                  <TableRow key={assessment.id}>
                    <TableCell className="font-mono text-xs font-medium">{assessment.vulnerability_identifier ?? "—"}</TableCell>
                    <TableCell>
                      <StatusBadge status={assessment.status} />
                    </TableCell>
                    <TableCell>
                      <Badge tone={assessment.confidence === "high" ? "success" : assessment.confidence === "low" ? "warning" : "outline"}>
                        {assessment.confidence}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">{humanise(assessment.reachability)}</TableCell>
                    <TableCell>
                      <StatusBadge status={assessment.review_status} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDateTime(assessment.assessed_at ?? assessment.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="outline" onClick={() => openEditor(assessment)}>
                        Open
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={7} message="No assessments in this queue." />
              )}
            </TableBody>
          </Table>
          {assessments.data ? (
            <Pagination
              page={assessments.data.page}
              pages={assessments.data.pages}
              total={assessments.data.total}
              pageSize={assessments.data.page_size}
              onPage={setPage}
            />
          ) : null}
        </div>
      )}

      {!assessments.isLoading && assessments.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="Nothing awaiting review"
            description="Assessments are generated automatically when a vulnerability sync finds a matching component. Run a sync from an SBOM to populate this queue."
            icon={<ShieldQuestion className="h-5 w-5" />}
          />
        </div>
      ) : null}

      <Dialog
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? `Assessment · ${selected.vulnerability_identifier ?? "vulnerability"}` : "Assessment"}
        description="State what the evidence supports. Unknown reachability must not be recorded as safe."
        size="lg"
        footer={
          <>
            <Button variant="outline" onClick={() => setSelected(null)}>
              Close
            </Button>
            {can("assessment:write") ? (
              <Button onClick={() => update.mutate()} loading={update.isPending}>
                Save assessment
              </Button>
            ) : null}
            {can("assessment:review") ? (
              <>
                <Button
                  variant="outline"
                  onClick={() =>
                    selected && review.mutate({ id: selected.id, decision: "changes_requested", comment: form.analyst_notes || "Please provide more evidence." })
                  }
                  loading={review.isPending}
                >
                  Request changes
                </Button>
                <Button
                  onClick={() => selected && review.mutate({ id: selected.id, decision: "approved", comment: form.analyst_notes || "Reviewed." })}
                  loading={review.isPending}
                >
                  <CheckCircle2 className="h-4 w-4" /> Approve
                </Button>
              </>
            ) : null}
          </>
        }
      >
        {selected ? (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Status" htmlFor="assess-status">
                <Select
                  id="assess-status"
                  value={form.status}
                  onChange={(event) => setForm({ ...form, status: event.target.value })}
                >
                  {STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {humanise(status)}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Confidence" htmlFor="assess-confidence">
                <Select
                  id="assess-confidence"
                  value={form.confidence}
                  onChange={(event) => setForm({ ...form, confidence: event.target.value })}
                >
                  {["high", "medium", "low", "unknown"].map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Reachability" htmlFor="assess-reachability">
                <Select
                  id="assess-reachability"
                  value={form.reachability}
                  onChange={(event) => setForm({ ...form, reachability: event.target.value })}
                >
                  {REACHABILITY.map((value) => (
                    <option key={value} value={value}>
                      {humanise(value)}
                    </option>
                  ))}
                </Select>
              </Field>
            </div>

            <Field label="Reasoning" htmlFor="assess-reasoning" hint="Explain which evidence supports this state.">
              <Textarea
                id="assess-reasoning"
                rows={6}
                value={form.reasoning}
                onChange={(event) => setForm({ ...form, reasoning: event.target.value })}
              />
            </Field>
            <Field label="Analyst notes" htmlFor="assess-notes" hint="Optional. Used as the review comment when you approve or request changes.">
              <Textarea
                id="assess-notes"
                rows={3}
                value={form.analyst_notes}
                onChange={(event) => setForm({ ...form, analyst_notes: event.target.value })}
              />
            </Field>

            {selected.evidence_refs.length > 0 ? (
              <Alert tone="info" title="Linked evidence">
                {selected.evidence_refs.length} evidence record(s) attached.{" "}
                <a href="/evidence" className="underline">
                  Open evidence vault
                </a>
              </Alert>
            ) : (
              <Alert tone="warning" title="No evidence attached">
                A decision without evidence is harder to defend during an audit. Attach a record in the evidence
                vault and reference it here.
              </Alert>
            )}

            {Object.keys(selected.factors).length > 0 ? (
              <div>
                <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">Deterministic factors</p>
                <pre className="max-h-40 overflow-auto rounded-md border bg-muted/40 p-3 text-[10px] scrollbar-thin">
                  {JSON.stringify(selected.factors, null, 2)}
                </pre>
              </div>
            ) : null}
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}
