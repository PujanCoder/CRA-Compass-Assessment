"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ExternalLink } from "lucide-react";

import { useAuth } from "@/components/auth";
import { ComplianceReadiness } from "@/components/intelligence/compliance-readiness";
import { api, errorMessage } from "@/lib/api";
import type { ComplianceMapping, Page, Product, ProductCompliance } from "@/lib/types";
import { formatDate, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Progress, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Disclaimer, EmptyState, ErrorState, LoadingPanel, PageHeader, StatCard, StatusBadge } from "@/components/ui/states";

const STATUSES = ["not_assessed", "in_progress", "compliant", "partially_compliant", "non_compliant", "not_applicable"];
const VERIFICATION_LEVELS = ["not_assessed", "self_declared", "evidence_submitted", "technically_verified", "independently_assessed"];

export default function CompliancePage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [productId, setProductId] = React.useState("");
  const [editing, setEditing] = React.useState<ComplianceMapping | null>(null);
  const [notes, setNotes] = React.useState("");

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  React.useEffect(() => {
    if (!productId && products.data?.items.length) setProductId(products.data.items[0].id);
  }, [products.data, productId]);

  const compliance = useQuery({
    queryKey: ["product", productId, "compliance"],
    queryFn: () => api.get<ProductCompliance>(`/api/v1/products/${productId}/compliance`),
    enabled: Boolean(productId),
  });

  const update = useMutation({
    mutationFn: ({ requirementId, status }: { requirementId: string; status: string }) =>
      api.patch(`/api/v1/products/${productId}/compliance/${requirementId}`, {
        status,
        notes: editing?.notes ?? undefined,
      }),
    onSuccess: async () => {
      toast.success("Requirement updated");
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "compliance"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const updateVerification = useMutation({
    mutationFn: ({ requirementId, level }: { requirementId: string; level: string }) =>
      api.patch(`/api/v1/products/${productId}/compliance/${requirementId}`, { verification_level: level }),
    onSuccess: async () => {
      toast.success("Verification level recorded");
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "compliance"] });
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "compliance-readiness"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const saveNotes = useMutation({
    mutationFn: () =>
      api.patch(`/api/v1/products/${productId}/compliance/${editing?.requirement_id}`, {
        status: editing?.status,
        notes,
      }),
    onSuccess: async () => {
      toast.success("Notes saved");
      setEditing(null);
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "compliance"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  if (products.isLoading) return <LoadingPanel rows={5} />;

  const mappings = compliance.data?.mappings ?? [];
  const summary = compliance.data?.summary ?? {};
  const total = summary.total ?? 0;
  const compliant = summary.compliant ?? 0;

  return (
    <div>
      <PageHeader
        eyebrow="Regulation (EU) 2024/2847"
        title="CRA compliance workspace"
        description="Map product evidence to Cyber Resilience Act requirements. References point to EUR-Lex and record a verification date."
        actions={
          <Select className="w-72" value={productId} onChange={(event) => setProductId(event.target.value)} aria-label="Select product">
            {(products.data?.items ?? []).map((product) => (
              <option key={product.id} value={product.id}>
                {product.name} · {product.version}
              </option>
            ))}
          </Select>
        }
      />

      {(products.data?.items.length ?? 0) === 0 ? (
        <EmptyState title="No products" description="Create a product before mapping regulatory requirements." />
      ) : compliance.isError ? (
        <ErrorState message={errorMessage(compliance.error)} onRetry={() => compliance.refetch()} />
      ) : compliance.isLoading ? (
        <LoadingPanel rows={6} />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Requirements" value={total} hint="Applicable to this product" />
            <StatCard label="Compliant" value={compliant} tone="success" hint={`${((compliant / Math.max(total, 1)) * 100).toFixed(0)}% coverage`} />
            <StatCard label="In progress" value={summary.in_progress ?? 0} tone="warning" />
            <StatCard label="Not assessed" value={summary.not_assessed ?? 0} />
          </div>

          <Card className="mt-4">
            <CardHeader>
              <CardTitle>Coverage</CardTitle>
              <p className="text-xs text-muted-foreground">Progress reflects the recorded status of each requirement, not an audit result.</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <Progress value={total ? (compliant / total) * 100 : 0} />
              <div className="flex flex-wrap gap-2">
                {Object.entries(summary)
                  .filter(([key]) => key !== "total")
                  .map(([status, count]) => (
                    <span key={status} className="flex items-center gap-1.5 text-xs">
                      <StatusBadge status={status} />
                      <span className="tabular-nums text-muted-foreground">{count}</span>
                    </span>
                  ))}
              </div>
              <Disclaimer>{compliance.data?.disclaimer}</Disclaimer>
            </CardContent>
          </Card>

          <div className="mt-4">
            <ComplianceReadiness productId={productId} />
          </div>

          <div className="mt-4 card-surface">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-28">Reference</TableHead>
                  <TableHead>Requirement</TableHead>
                  <TableHead>Category</TableHead>
                  <TableHead className="w-44">Status</TableHead>
                  <TableHead className="w-40">Verification</TableHead>
                  <TableHead>Evidence</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead className="text-right">Notes</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {mappings.length > 0 ? (
                  mappings.map((mapping) => (
                    <TableRow key={mapping.id}>
                      <TableCell className="font-mono text-[11px]">{mapping.requirement?.reference}</TableCell>
                      <TableCell>
                        <p className="text-xs font-medium">{mapping.requirement?.title}</p>
                        <p className="line-clamp-2 text-[11px] text-muted-foreground">{mapping.requirement?.description}</p>
                      </TableCell>
                      <TableCell>
                        <Badge tone={mapping.requirement?.category === "legal_requirement" ? "default" : "outline"} className="text-[10px]">
                          {humanise(mapping.requirement?.category ?? "legal_requirement")}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {can("compliance:write") ? (
                          <Select
                            className="h-8 text-xs"
                            value={mapping.status}
                            onChange={(event) => update.mutate({ requirementId: mapping.requirement_id, status: event.target.value })}
                            aria-label={`Status for ${mapping.requirement?.reference}`}
                          >
                            {STATUSES.map((status) => (
                              <option key={status} value={status}>
                                {humanise(status)}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <StatusBadge status={mapping.status} />
                        )}
                      </TableCell>
                      <TableCell>
                        {can("compliance:write") ? (
                          <Select
                            className="h-8 text-xs"
                            value={mapping.verification_level ?? "not_assessed"}
                            onChange={(event) =>
                              updateVerification.mutate({ requirementId: mapping.requirement_id, level: event.target.value })
                            }
                            aria-label={`Verification level for ${mapping.requirement?.reference}`}
                          >
                            {VERIFICATION_LEVELS.map((level) => (
                              <option
                                key={level}
                                value={level}
                                disabled={level === "technically_verified" && mapping.evidence_ids.length === 0}
                              >
                                {humanise(level)}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <Badge tone="outline">{humanise(mapping.verification_level ?? "not_assessed")}</Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {mapping.evidence_ids.length ? `${mapping.evidence_ids.length} record(s)` : "—"}
                        {mapping.responsible_person ? (
                          <p className="text-[10px]">{mapping.responsible_person}</p>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        {mapping.requirement?.source_url ? (
                          <a
                            href={mapping.requirement.source_url}
                            target="_blank"
                            rel="noopener noreferrer nofollow"
                            className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline"
                          >
                            <ExternalLink className="h-3 w-3" /> EUR-Lex
                          </a>
                        ) : (
                          "—"
                        )}
                        <p className="text-[10px] text-muted-foreground">
                          verified {formatDate(mapping.requirement?.last_verified_at)}
                        </p>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setEditing(mapping);
                            setNotes(mapping.notes ?? "");
                          }}
                        >
                          Notes
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={7} message="No requirements mapped for this product." />
                )}
              </TableBody>
            </Table>
          </div>

          <div className="mt-4">
            <Alert tone="warning" title="Regulatory scope">
              The catalogue distinguishes legal requirements from technical interpretations and internal
              recommendations. Only the legal text on EUR-Lex is authoritative, and CRA Compass does not provide
              legal advice.
            </Alert>
          </div>
        </>
      )}

      <Dialog
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        title={editing ? `Notes · ${editing.requirement?.reference}` : "Notes"}
        description={editing?.requirement?.title}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditing(null)}>
              Cancel
            </Button>
            <Button onClick={() => saveNotes.mutate()} loading={saveNotes.isPending}>
              Save notes
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground">{editing?.requirement?.description}</p>
          {editing?.requirement?.required_evidence.length ? (
            <div>
              <p className="mb-1 text-[11px] uppercase tracking-wider text-muted-foreground">Expected evidence</p>
              <ul className="space-y-1 text-xs text-muted-foreground">
                {editing.requirement.required_evidence.map((item) => (
                  <li key={item}>• {item}</li>
                ))}
              </ul>
            </div>
          ) : null}
          <Textarea rows={5} value={notes} onChange={(event) => setNotes(event.target.value)} placeholder="Where the evidence lives, who approved it, and any gaps." />
        </div>
      </Dialog>
    </div>
  );
}
