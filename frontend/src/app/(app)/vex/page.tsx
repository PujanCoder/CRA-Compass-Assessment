"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Download, FileCheck2, Plus } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Page, Product, VEXStatement, Vulnerability } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { Disclaimer, EmptyState, ErrorState, PageHeader, Pagination, StatusBadge } from "@/components/ui/states";

const JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
];

export default function VexPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [open, setOpen] = React.useState(false);
  const [preview, setPreview] = React.useState<VEXStatement | null>(null);
  const [form, setForm] = React.useState({
    product_id: "",
    vulnerability_id: "",
    status: "not_affected",
    justification: "code_not_reachable",
    impact_statement: "",
    action_statement: "",
    output_format: "cyclonedx",
  });

  const statements = useQuery({
    queryKey: ["vex", page],
    queryFn: () => api.get<Page<VEXStatement>>("/api/v1/vex", { page, page_size: 25 }),
  });

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const vulnerabilities = useQuery({
    queryKey: ["vulnerabilities", "options"],
    queryFn: () => api.get<Page<Vulnerability>>("/api/v1/vulnerabilities", { page_size: 200 }),
  });

  const create = useMutation({
    mutationFn: () => api.post<VEXStatement>("/api/v1/vex", form),
    onSuccess: async () => {
      toast.success("VEX statement created and validated");
      setOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["vex"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const validate = useMutation({
    mutationFn: (statement: VEXStatement) =>
      api.post<{ valid: boolean; document: Record<string, unknown> }>(`/api/v1/vex/${statement.id}/export`, {
        output_format: statement.output_format,
      }),
    onSuccess: (result, statement) => {
      toast.success(result.valid ? "Document validates against the target schema" : "Validation failed");
      setPreview({ ...statement, document: result.document });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const download = (statement: VEXStatement) => {
    const blob = new Blob([JSON.stringify(statement.document, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `vex-${statement.id.slice(0, 8)}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <PageHeader
        eyebrow="Disclosure"
        title="VEX statements"
        description="Vulnerability Exploitability eXchange documents in CycloneDX or CSAF form. Not-affected statements require a justification code."
        actions={
          can("vex:write") ? (
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> New statement
            </Button>
          ) : null
        }
      />

      <Disclaimer>
        A VEX statement is an assertion by your organisation. It is exported only after schema validation, and
        it does not by itself demonstrate that the vulnerable code is unreachable.
      </Disclaimer>

      <div className="mt-4 card-surface">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Statement</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Justification</TableHead>
              <TableHead>Format</TableHead>
              <TableHead>Version</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {statements.isLoading ? (
              <TableSkeleton rows={6} columns={7} />
            ) : statements.data && statements.data.items.length > 0 ? (
              statements.data.items.map((statement) => (
                <TableRow key={statement.id}>
                  <TableCell className="font-mono text-xs font-medium">
                    {statement.vulnerability_identifier ?? statement.vulnerability_id.slice(0, 8)}
                  </TableCell>
                  <TableCell>
                    <StatusBadge status={statement.status} />
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{statement.justification ?? "—"}</TableCell>
                  <TableCell>
                    <Badge tone="outline" className="uppercase">
                      {statement.output_format}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs">{statement.version}</TableCell>
                  <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                    {formatDateTime(statement.created_at)}
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-1">
                      <Button size="sm" variant="outline" onClick={() => validate.mutate(statement)}>
                        <FileCheck2 className="h-3.5 w-3.5" /> Validate
                      </Button>
                      <Button size="icon" variant="ghost" onClick={() => download(statement)} aria-label="Download VEX">
                        <Download className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))
            ) : (
              <TableEmpty colSpan={7} message="No VEX statements issued yet." />
            )}
          </TableBody>
        </Table>
        {statements.data ? (
          <Pagination
            page={statements.data.page}
            pages={statements.data.pages}
            total={statements.data.total}
            pageSize={statements.data.page_size}
            onPage={setPage}
          />
        ) : null}
      </div>

      {!statements.isLoading && statements.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="No statements yet"
            description="Create a VEX statement when you can justify why a finding does not affect the product, or when a fix has shipped."
            action={can("vex:write") ? <Button onClick={() => setOpen(true)}>Create statement</Button> : undefined}
          />
        </div>
      ) : null}

      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title="New VEX statement"
        description="Select the product and vulnerability, then record the analysis."
        footer={
          <>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => create.mutate()}
              loading={create.isPending}
              disabled={!form.product_id || !form.vulnerability_id}
            >
              Create and validate
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Product" htmlFor="vex-product">
              <Select id="vex-product" value={form.product_id} onChange={(event) => setForm({ ...form, product_id: event.target.value })}>
                <option value="">Select…</option>
                {(products.data?.items ?? []).map((product) => (
                  <option key={product.id} value={product.id}>
                    {product.name}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Vulnerability" htmlFor="vex-vulnerability">
              <Select
                id="vex-vulnerability"
                value={form.vulnerability_id}
                onChange={(event) => setForm({ ...form, vulnerability_id: event.target.value })}
              >
                <option value="">Select…</option>
                {(vulnerabilities.data?.items ?? []).map((vulnerability) => (
                  <option key={vulnerability.id} value={vulnerability.id}>
                    {vulnerability.canonical_id}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Status" htmlFor="vex-status">
              <Select id="vex-status" value={form.status} onChange={(event) => setForm({ ...form, status: event.target.value })}>
                {["not_affected", "affected", "fixed", "under_investigation"].map((value) => (
                  <option key={value} value={value}>
                    {humanise(value)}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Justification" htmlFor="vex-justification">
              <Select
                id="vex-justification"
                value={form.justification}
                onChange={(event) => setForm({ ...form, justification: event.target.value })}
              >
                {JUSTIFICATIONS.map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Output format" htmlFor="vex-format">
              <Select
                id="vex-format"
                value={form.output_format}
                onChange={(event) => setForm({ ...form, output_format: event.target.value })}
              >
                <option value="cyclonedx">CycloneDX</option>
                <option value="csaf">CSAF 2.0</option>
              </Select>
            </Field>
          </div>
          <Field label="Impact statement" htmlFor="vex-impact" hint="Why the vulnerability does or does not affect the product.">
            <Textarea
              id="vex-impact"
              rows={3}
              value={form.impact_statement}
              onChange={(event) => setForm({ ...form, impact_statement: event.target.value })}
            />
          </Field>
          <Field label="Action statement" htmlFor="vex-action" hint="What a consumer should do.">
            <Textarea
              id="vex-action"
              rows={2}
              value={form.action_statement}
              onChange={(event) => setForm({ ...form, action_statement: event.target.value })}
            />
          </Field>
          <Alert tone="info">
            CycloneDX exports are validated against the official 1.5 schema. CSAF exports are validated
            structurally against the required VEX fields.
          </Alert>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(preview)}
        onClose={() => setPreview(null)}
        title="Exported document"
        description="Validated output ready for distribution."
        size="lg"
        footer={
          <>
            <Button variant="outline" onClick={() => setPreview(null)}>
              Close
            </Button>
            {preview ? <Button onClick={() => download(preview)}>Download JSON</Button> : null}
          </>
        }
      >
        <pre className="max-h-[60vh] overflow-auto rounded-md border bg-muted/40 p-3 text-[10px] scrollbar-thin">
          {preview ? JSON.stringify(preview.document, null, 2) : ""}
        </pre>
      </Dialog>
    </div>
  );
}
