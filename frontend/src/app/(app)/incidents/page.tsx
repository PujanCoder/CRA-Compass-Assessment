"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Plus, ShieldAlert } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Deadline, Incident, Page, Product } from "@/lib/types";
import { formatDateTime, humanise, relativeTime } from "@/lib/utils";
import { Alert, Badge, Button, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader, Pagination, SeverityBadge, StatusBadge } from "@/components/ui/states";

export default function IncidentsPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [statusFilter, setStatusFilter] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const [form, setForm] = React.useState({
    title: "",
    description: "",
    incident_type: "actively_exploited_vulnerability",
    severity: "critical",
    awareness_at: new Date().toISOString().slice(0, 16),
    actively_exploited: true,
    reportable: true,
    reportability_rationale: "",
    corrective_measures: "",
    product_ids: [] as string[],
  });

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const incidents = useQuery({
    queryKey: ["incidents", page, statusFilter],
    queryFn: () =>
      api.get<Page<Incident>>("/api/v1/incidents", { page, page_size: 20, status: statusFilter || undefined }),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Incident>("/api/v1/incidents", {
        ...form,
        awareness_at: form.awareness_at ? new Date(form.awareness_at).toISOString() : undefined,
        reportability_rationale: form.reportability_rationale || undefined,
        corrective_measures: form.corrective_measures || undefined,
      }),
    onSuccess: async () => {
      toast.success("Incident created with deadline tracking");
      setOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const deadlineFor = (incident: Incident, stage: Deadline["stage"]) =>
    incident.deadlines.find((deadline) => deadline.stage === stage);

  return (
    <div>
      <PageHeader
        eyebrow="Article 14"
        title="Incidents and reporting clocks"
        description="Early warning (24 h), vulnerability notification (72 h) and final report are tracked as separate clocks."
        actions={
          can("incident:write") ? (
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> New incident
            </Button>
          ) : null
        }
      />

      <Alert tone="warning" title="Manufacturer responsibility">
        CRA Compass prepares and tracks reporting material. Determining reportability and submitting to the CSIRT
        or ENISA remains the manufacturer&apos;s responsibility.
      </Alert>

      <div className="mb-4 mt-4 flex flex-wrap gap-2">
        <Select className="w-56" value={statusFilter} onChange={(event) => { setStatusFilter(event.target.value); setPage(1); }} aria-label="Filter by status">
          <option value="">All statuses</option>
          {["draft", "open", "investigating", "contained", "reporting", "closed"].map((status) => (
            <option key={status} value={status}>
              {humanise(status)}
            </option>
          ))}
        </Select>
      </div>

      {incidents.isError ? (
        <ErrorState message={errorMessage(incidents.error)} onRetry={() => incidents.refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Reference</TableHead>
                <TableHead>Incident</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Early warning</TableHead>
                <TableHead>72-hour notice</TableHead>
                <TableHead>Final report</TableHead>
                <TableHead className="text-right">Reports</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {incidents.isLoading ? (
                <TableSkeleton rows={6} columns={8} />
              ) : incidents.data && incidents.data.items.length > 0 ? (
                incidents.data.items.map((incident) => (
                  <TableRow key={incident.id}>
                    <TableCell className="font-mono text-xs">{incident.reference}</TableCell>
                    <TableCell>
                      <Link href={`/incidents/${incident.id}`} className="text-xs font-medium hover:underline">
                        {incident.title}
                      </Link>
                      <p className="text-[11px] text-muted-foreground">{humanise(incident.incident_type)}</p>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={incident.severity} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={incident.status} />
                    </TableCell>
                    {(["early_warning", "vulnerability_notification", "final_report"] as const).map((stage) => {
                      const deadline = deadlineFor(incident, stage);
                      return (
                        <TableCell key={stage} className="text-xs">
                          {deadline?.due_at ? (
                            <span className="flex flex-col gap-0.5">
                              <StatusBadge status={deadline.state} />
                              <span className="text-[10px] text-muted-foreground">
                                {relativeTime(deadline.due_at)}
                              </span>
                            </span>
                          ) : (
                            <span className="text-muted-foreground">{deadline?.state === "not_started" ? "clock not started" : "—"}</span>
                          )}
                        </TableCell>
                      );
                    })}
                    <TableCell className="text-right">
                      <Badge tone="outline">{incident.report_count}</Badge>
                    </TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={8} message="No incidents recorded." />
              )}
            </TableBody>
          </Table>
          {incidents.data ? (
            <Pagination page={incidents.data.page} pages={incidents.data.pages} total={incidents.data.total} pageSize={incidents.data.page_size} onPage={setPage} />
          ) : null}
        </div>
      )}

      {!incidents.isLoading && incidents.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="No incidents"
            description="Create an incident when a vulnerability is actively exploited or a severe security incident affects a product."
            icon={<ShieldAlert className="h-5 w-5" />}
            action={can("incident:write") ? <Button onClick={() => setOpen(true)}>Create incident</Button> : undefined}
          />
        </div>
      ) : null}

      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title="New incident"
        description="Record when you became aware of the incident; the Article 14 clocks start from that moment."
        size="lg"
        footer={
          <>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => create.mutate()} loading={create.isPending} disabled={!form.title || form.description.length < 10}>
              Create incident
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Title" htmlFor="inc-title">
            <Input id="inc-title" value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} />
          </Field>
          <Field label="Description" htmlFor="inc-description" hint="What happened, which products are affected, and what evidence exists.">
            <Textarea id="inc-description" rows={4} value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Type" htmlFor="inc-type">
              <Select id="inc-type" value={form.incident_type} onChange={(event) => setForm({ ...form, incident_type: event.target.value })}>
                <option value="actively_exploited_vulnerability">Actively exploited vulnerability</option>
                <option value="severe_security_incident">Severe security incident</option>
                <option value="vulnerability">Vulnerability</option>
              </Select>
            </Field>
            <Field label="Severity" htmlFor="inc-severity">
              <Select id="inc-severity" value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value })}>
                {["critical", "high", "medium", "low"].map((value) => (
                  <option key={value} value={value}>
                    {humanise(value)}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Aware at" htmlFor="inc-awareness" hint="Local time; stored as UTC.">
              <Input
                id="inc-awareness"
                type="datetime-local"
                value={form.awareness_at}
                onChange={(event) => setForm({ ...form, awareness_at: event.target.value })}
              />
            </Field>
          </div>
          <Field label="Affected products" htmlFor="inc-products">
            <select
              id="inc-products"
              multiple
              className="h-32 w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
              value={form.product_ids}
              onChange={(event) =>
                setForm({ ...form, product_ids: Array.from(event.target.selectedOptions).map((option) => option.value) })
              }
            >
              {(products.data?.items ?? []).map((product) => (
                <option key={product.id} value={product.id}>
                  {product.name} · {product.version}
                </option>
              ))}
            </select>
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={form.actively_exploited}
                onChange={(event) => setForm({ ...form, actively_exploited: event.target.checked })}
              />
              Actively exploited
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={form.reportable}
                onChange={(event) => setForm({ ...form, reportable: event.target.checked })}
              />
              Reportable under Article 14
            </label>
          </div>
          <Field label="Reportability rationale" htmlFor="inc-rationale" hint="Why you consider the incident reportable (or not).">
            <Textarea id="inc-rationale" rows={2} value={form.reportability_rationale} onChange={(event) => setForm({ ...form, reportability_rationale: event.target.value })} />
          </Field>
          <Field label="Corrective measures" htmlFor="inc-measures" hint="The final-report clock starts when a corrective measure becomes available.">
            <Textarea id="inc-measures" rows={2} value={form.corrective_measures} onChange={(event) => setForm({ ...form, corrective_measures: event.target.value })} />
          </Field>
        </div>
      </Dialog>
    </div>
  );
}
