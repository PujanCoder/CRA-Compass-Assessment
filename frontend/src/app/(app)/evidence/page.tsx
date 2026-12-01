"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Plus, Search, ShieldCheck } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Evidence, Page, Product, Vulnerability } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Button, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { Disclaimer, EmptyState, ErrorState, PageHeader, Pagination, StatusBadge } from "@/components/ui/states";

const EVIDENCE_TYPES = [
  "manual",
  "sbom",
  "vulnerability_database",
  "scanner",
  "dependency",
  "reachability",
  "vex",
  "remediation",
  "human_approval",
  "incident",
  "compliance",
];

export default function EvidencePage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [debounced, setDebounced] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [verification, setVerification] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const [detail, setDetail] = React.useState<Evidence | null>(null);
  const [form, setForm] = React.useState({
    evidence_type: "manual",
    title: "",
    source: "",
    source_url: "",
    content: "",
    product_id: "",
    related_vulnerability_id: "",
    collection_method: "manual entry",
  });

  React.useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const vulnerabilities = useQuery({
    queryKey: ["vulnerabilities", "options"],
    queryFn: () => api.get<Page<Vulnerability>>("/api/v1/vulnerabilities", { page_size: 200 }),
  });

  const evidence = useQuery({
    queryKey: ["evidence", page, debounced, typeFilter, verification],
    queryFn: () =>
      api.get<Page<Evidence>>("/api/v1/evidence", {
        page,
        page_size: 25,
        q: debounced || undefined,
        evidence_type: typeFilter || undefined,
        verification: verification || undefined,
      }),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Evidence>("/api/v1/evidence", {
        ...form,
        product_id: form.product_id || undefined,
        related_vulnerability_id: form.related_vulnerability_id || undefined,
        source_url: form.source_url || undefined,
      }),
    onSuccess: async () => {
      toast.success("Evidence stored with a SHA-256 digest");
      setOpen(false);
      setForm({ ...form, title: "", source: "", source_url: "", content: "" });
      await queryClient.invalidateQueries({ queryKey: ["evidence"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const verify = useMutation({
    mutationFn: (id: string) => api.post<{ intact: boolean; verification_status: string }>(`/api/v1/evidence/${id}/verify`),
    onSuccess: async (result) => {
      if (result.intact) toast.success("Integrity verified: stored digest matches the object");
      else toast.error("Integrity check failed: the stored object has changed");
      await queryClient.invalidateQueries({ queryKey: ["evidence"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Traceability"
        title="Evidence vault"
        description="Immutable references for every important finding, with a SHA-256 digest and an integrity check that detects later modification."
        actions={
          can("evidence:write") ? (
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> Add evidence
            </Button>
          ) : null
        }
      />

      <Disclaimer>
        A stored digest proves the object has not changed since collection; it does not make the record
        cryptographically immutable. Use the verify action before relying on a record in an audit.
      </Disclaimer>

      <div className="mb-4 mt-4 flex flex-col gap-2 sm:flex-row">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder="Search by title or source"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            aria-label="Search evidence"
          />
        </div>
        <Select className="sm:w-56" value={typeFilter} onChange={(event) => { setTypeFilter(event.target.value); setPage(1); }} aria-label="Filter by type">
          <option value="">All evidence types</option>
          {EVIDENCE_TYPES.map((type) => (
            <option key={type} value={type}>
              {humanise(type)}
            </option>
          ))}
        </Select>
        <Select className="sm:w-48" value={verification} onChange={(event) => { setVerification(event.target.value); setPage(1); }} aria-label="Filter by verification">
          <option value="">Any verification</option>
          <option value="verified">Verified</option>
          <option value="unverified">Unverified</option>
          <option value="tampered">Tampered</option>
        </Select>
      </div>

      {evidence.isError ? (
        <ErrorState message={errorMessage(evidence.error)} onRetry={() => evidence.refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Title</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Integrity</TableHead>
                <TableHead>Collected</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {evidence.isLoading ? (
                <TableSkeleton rows={8} columns={6} />
              ) : evidence.data && evidence.data.items.length > 0 ? (
                evidence.data.items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <button className="text-left text-xs font-medium hover:underline" onClick={() => setDetail(item)}>
                        {item.title}
                      </button>
                      <p className="font-mono text-[10px] text-muted-foreground">{item.sha256.slice(0, 24)}…</p>
                    </TableCell>
                    <TableCell className="text-xs">{humanise(item.evidence_type)}</TableCell>
                    <TableCell className="max-w-[220px] truncate text-xs text-muted-foreground">{item.source}</TableCell>
                    <TableCell>
                      <StatusBadge status={item.verification_status} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(item.collected_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" variant="outline" onClick={() => verify.mutate(item.id)} loading={verify.isPending && verify.variables === item.id}>
                        <ShieldCheck className="h-3.5 w-3.5" /> Verify
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={6} message="No evidence records match the filters." />
              )}
            </TableBody>
          </Table>
          {evidence.data ? (
            <Pagination page={evidence.data.page} pages={evidence.data.pages} total={evidence.data.total} pageSize={evidence.data.page_size} onPage={setPage} />
          ) : null}
        </div>
      )}

      {!evidence.isLoading && evidence.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="No evidence recorded"
            description="Attach the documents, analysis outputs and approvals that support your assessments and regulatory mappings."
            action={can("evidence:write") ? <Button onClick={() => setOpen(true)}>Add evidence</Button> : undefined}
          />
        </div>
      ) : null}

      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title="Add evidence"
        description="The content is stored as an object with a SHA-256 digest."
        footer={
          <>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => create.mutate()} loading={create.isPending} disabled={!form.title || !form.source || !form.content}>
              Store evidence
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Evidence type" htmlFor="evidence-type">
              <Select id="evidence-type" value={form.evidence_type} onChange={(event) => setForm({ ...form, evidence_type: event.target.value })}>
                {EVIDENCE_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {humanise(type)}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Collection method" htmlFor="evidence-method">
              <Input id="evidence-method" value={form.collection_method} onChange={(event) => setForm({ ...form, collection_method: event.target.value })} />
            </Field>
          </div>
          <Field label="Title" htmlFor="evidence-title">
            <Input id="evidence-title" value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Source" htmlFor="evidence-source" hint="Tool, analyst or document name.">
              <Input id="evidence-source" value={form.source} onChange={(event) => setForm({ ...form, source: event.target.value })} />
            </Field>
            <Field label="Source URL" htmlFor="evidence-url">
              <Input id="evidence-url" value={form.source_url} onChange={(event) => setForm({ ...form, source_url: event.target.value })} placeholder="https://" />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Product" htmlFor="evidence-product">
              <Select id="evidence-product" value={form.product_id} onChange={(event) => setForm({ ...form, product_id: event.target.value })}>
                <option value="">Not linked</option>
                {(products.data?.items ?? []).map((product) => (
                  <option key={product.id} value={product.id}>
                    {product.name}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Vulnerability" htmlFor="evidence-vuln">
              <Select
                id="evidence-vuln"
                value={form.related_vulnerability_id}
                onChange={(event) => setForm({ ...form, related_vulnerability_id: event.target.value })}
              >
                <option value="">Not linked</option>
                {(vulnerabilities.data?.items ?? []).map((vulnerability) => (
                  <option key={vulnerability.id} value={vulnerability.id}>
                    {vulnerability.canonical_id}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <Field label="Content" htmlFor="evidence-content" hint="Paste the evidence text. Binary artefacts are out of scope for this build.">
            <Textarea id="evidence-content" rows={6} value={form.content} onChange={(event) => setForm({ ...form, content: event.target.value })} />
          </Field>
          <Alert tone="info">
            Evidence is tenant-scoped and append-only through the API. There is no update or delete endpoint.
          </Alert>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(detail)}
        onClose={() => setDetail(null)}
        title={detail?.title ?? "Evidence"}
        description={detail ? `${humanise(detail.evidence_type)} · collected ${formatDateTime(detail.collected_at)}` : undefined}
        size="lg"
        footer={<Button variant="outline" onClick={() => setDetail(null)}>Close</Button>}
      >
        {detail ? (
          <div className="space-y-4">
            <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-[11px] uppercase tracking-wider text-muted-foreground">Source</dt>
                <dd>{detail.source}</dd>
              </div>
              <div>
                <dt className="text-[11px] uppercase tracking-wider text-muted-foreground">Collection method</dt>
                <dd>{detail.collection_method}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[11px] uppercase tracking-wider text-muted-foreground">SHA-256</dt>
                <dd className="break-all font-mono text-[11px]">{detail.sha256}</dd>
              </div>
              <div>
                <dt className="text-[11px] uppercase tracking-wider text-muted-foreground">Integrity</dt>
                <dd>
                  <StatusBadge status={detail.verification_status} />
                </dd>
              </div>
              <div>
                <dt className="text-[11px] uppercase tracking-wider text-muted-foreground">Size</dt>
                <dd>{detail.size_bytes} bytes</dd>
              </div>
            </dl>
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md border bg-muted/40 p-3 text-xs scrollbar-thin">
              {detail.content ?? "(binary or object reference)"}
            </pre>
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}
