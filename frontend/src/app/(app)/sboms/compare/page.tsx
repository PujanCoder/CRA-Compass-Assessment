"use client";

import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, GitCompareArrows } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import type { Page, Product, SBOM } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Card, CardContent, CardHeader, CardTitle, Select } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, LoadingPanel, PageHeader, StatCard } from "@/components/ui/states";

type ComponentChange = {
  name: string;
  purl: string | null;
  from?: string | null;
  to?: string | null;
  version?: string | null;
  change?: string;
};

type SbomSide = {
  id: string;
  created_at: string;
  components: number;
  format: string;
  filename: string | null;
  scanned_at: string | null;
};

type VulnerabilityChange = {
  canonical_id: string;
  severity: string;
  cvss: number | null;
  known_exploited: boolean;
};

type Diff = {
  left: SbomSide;
  right: SbomSide;
  summary: {
    added: number;
    removed: number;
    upgraded: number;
    downgraded: number;
    changed: number;
    unchanged: number;
    dependency_edges_added: number;
    dependency_edges_removed: number;
    new_vulnerabilities: number;
    resolved_vulnerabilities: number;
    vulnerability_comparison: "both_scanned" | "not_comparable";
  };
  added: ComponentChange[];
  removed: ComponentChange[];
  upgraded: ComponentChange[];
  downgraded: ComponentChange[];
  changed: ComponentChange[];
  new_vulnerabilities: VulnerabilityChange[];
  resolved_vulnerabilities: VulnerabilityChange[];
  note: string;
};

function unscannedNote(diff: Diff): string {
  const missing = [diff.left, diff.right]
    .filter((side) => !side.scanned_at)
    .map((side) => side.filename ?? side.id);
  return `Component changes are accurate, but findings are not compared because ${
    missing.length === 2 ? "neither document has" : `${missing[0]} has`
  } been scanned for vulnerabilities yet. Run a vulnerability sync on the document, then compare again.`;
}

export default function CompareSbomsPage() {
  const [productId, setProductId] = React.useState("");
  const [fromId, setFromId] = React.useState("");
  const [toId, setToId] = React.useState("");

  const products = useQuery({
    queryKey: ["products", "compare"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const sboms = useQuery({
    queryKey: ["sboms", "compare", productId],
    queryFn: () => api.get<Page<SBOM>>("/api/v1/sboms", { product_id: productId, page_size: 100 }),
    enabled: Boolean(productId),
  });

  const diff = useQuery({
    queryKey: ["sbom-diff", fromId, toId],
    queryFn: () => api.get<Diff>(`/api/v1/sboms/${fromId}/diff/${toId}`),
    enabled: Boolean(fromId && toId && fromId !== toId),
    retry: false,
  });

  return (
    <div>
      <Link href="/sboms" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> All SBOMs
      </Link>

      <PageHeader
        eyebrow="SBOM intelligence"
        title="Compare SBOM versions"
        description="See which components were added, removed, upgraded or downgraded between two SBOMs of the same product, and which findings changed."
      />

      <Card>
        <CardContent className="grid gap-3 pt-4 sm:grid-cols-3">
          <label className="text-xs">
            <span className="mb-1 block font-medium">Product</span>
            <Select
              value={productId}
              onChange={(event) => {
                setProductId(event.target.value);
                setFromId("");
                setToId("");
              }}
            >
              <option value="">Select a product…</option>
              {(products.data?.items ?? []).map((product) => (
                <option key={product.id} value={product.id}>
                  {product.name}
                </option>
              ))}
            </Select>
          </label>
          <label className="text-xs">
            <span className="mb-1 block font-medium">Baseline SBOM</span>
            <Select value={fromId} onChange={(event) => setFromId(event.target.value)} disabled={!productId}>
              <option value="">Select…</option>
              {(sboms.data?.items ?? []).map((sbom) => (
                <option key={sbom.id} value={sbom.id}>
                  {formatDateTime(sbom.created_at)} · {sbom.component_count} components
                </option>
              ))}
            </Select>
          </label>
          <label className="text-xs">
            <span className="mb-1 block font-medium">Comparison SBOM</span>
            <Select value={toId} onChange={(event) => setToId(event.target.value)} disabled={!productId}>
              <option value="">Select…</option>
              {(sboms.data?.items ?? []).map((sbom) => (
                <option key={sbom.id} value={sbom.id}>
                  {formatDateTime(sbom.created_at)} · {sbom.component_count} components
                </option>
              ))}
            </Select>
          </label>
        </CardContent>
      </Card>

      <div className="mt-4">
        {!fromId || !toId ? (
          <EmptyState
            title="Choose two SBOMs"
            description="Pick a product and two SBOMs to compare. Both SBOMs must belong to the same product."
            icon={<GitCompareArrows className="h-5 w-5" />}
          />
        ) : diff.isLoading ? (
          <LoadingPanel rows={5} />
        ) : diff.isError ? (
          <ErrorState message={errorMessage(diff.error)} onRetry={() => diff.refetch()} />
        ) : diff.data ? (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
              <StatCard label="Added" value={diff.data.summary.added} />
              <StatCard label="Removed" value={diff.data.summary.removed} />
              <StatCard label="Upgraded" value={diff.data.summary.upgraded} tone="success" />
              <StatCard label="Downgraded" value={diff.data.summary.downgraded} tone={diff.data.summary.downgraded ? "warning" : "default"} />
              <StatCard
                label="New findings"
                value={diff.data.summary.vulnerability_comparison === "both_scanned" ? diff.data.new_vulnerabilities.length : "n/a"}
                tone={diff.data.new_vulnerabilities.length ? "danger" : "default"}
                hint={diff.data.summary.vulnerability_comparison === "both_scanned" ? undefined : "Both SBOMs must be scanned"}
              />
            </div>

            {diff.data.summary.vulnerability_comparison !== "both_scanned" ? (
              <Alert tone="warning" title="Findings are not compared">
                {unscannedNote(diff.data)}
              </Alert>
            ) : null}

            {[
              { title: "Upgraded components", rows: diff.data.upgraded, kind: "upgrade" },
              { title: "Downgraded components", rows: diff.data.downgraded, kind: "downgrade" },
              { title: "Added components", rows: diff.data.added, kind: "added" },
              { title: "Removed components", rows: diff.data.removed, kind: "removed" },
            ].map((section) => (
              <Card key={section.title}>
                <CardHeader>
                  <CardTitle>{section.title}</CardTitle>
                </CardHeader>
                <CardContent>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Component</TableHead>
                        <TableHead>Change</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {section.rows.length === 0 ? (
                        <TableEmpty colSpan={2} message={`No ${humanise(section.kind)} components.`} />
                      ) : (
                        section.rows.map((row) => (
                          <TableRow key={`${section.kind}-${row.purl ?? row.name}`}>
                            <TableCell className="text-xs">
                              <p className="font-medium">{row.name}</p>
                              <p className="truncate text-[10px] text-muted-foreground">{row.purl}</p>
                            </TableCell>
                            <TableCell className="text-xs">
                              {section.kind === "upgrade" || section.kind === "downgrade" ? (
                                <span>
                                  {row.from} → {row.to}
                                </span>
                              ) : (
                                row.version ?? "—"
                              )}
                            </TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            ))}

            <p className="text-[11px] text-muted-foreground">{diff.data.note}</p>

            <div className="grid gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle>New findings</CardTitle>
                </CardHeader>
                <CardContent>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Vulnerability</TableHead>
                        <TableHead>Component</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {diff.data.summary.vulnerability_comparison !== "both_scanned" ? (
                        <TableEmpty colSpan={2} message="Scan both SBOMs to compare findings." />
                      ) : diff.data.new_vulnerabilities.length === 0 ? (
                        <TableEmpty colSpan={2} message="No new findings introduced." />
                      ) : (
                        diff.data.new_vulnerabilities.map((finding) => (
                          <TableRow key={`new-${finding.canonical_id}`}>
                            <TableCell className="text-xs">
                              <Link href={`/vulnerabilities?q=${finding.canonical_id}`} className="hover:underline">
                                {finding.canonical_id}
                              </Link>
                              <span className="ml-1 text-[10px] uppercase text-muted-foreground">{finding.severity}</span>
                              {finding.known_exploited ? <span className="ml-1 text-[10px] text-rose-500">KEV</span> : null}
                            </TableCell>
                            <TableCell className="text-xs tabular-nums">{finding.cvss ?? "—"}</TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle>Resolved findings</CardTitle>
                </CardHeader>
                <CardContent>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Vulnerability</TableHead>
                        <TableHead>CVSS</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {diff.data.summary.vulnerability_comparison !== "both_scanned" ? (
                        <TableEmpty colSpan={2} message="Scan both SBOMs to compare findings." />
                      ) : diff.data.resolved_vulnerabilities.length === 0 ? (
                        <TableEmpty colSpan={2} message="No findings resolved by this change." />
                      ) : (
                        diff.data.resolved_vulnerabilities.map((finding) => (
                          <TableRow key={`resolved-${finding.canonical_id}`}>
                            <TableCell className="text-xs">{finding.canonical_id}</TableCell>
                            <TableCell className="text-xs tabular-nums">{finding.cvss ?? "—"}</TableCell>
                          </TableRow>
                        ))
                      )}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
