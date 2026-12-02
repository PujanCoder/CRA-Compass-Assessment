"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Download, FileUp, GitCompareArrows, Layers, Play, RefreshCw, Wrench } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Page, Product, SBOM, SyncReport, ToolStatus } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Button, Field, Input, Select, Skeleton } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader, Pagination, StatusBadge } from "@/components/ui/states";

function SbomsView() {
  const searchParams = useSearchParams();
  const initialProduct = searchParams.get("product") ?? "";
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [productFilter, setProductFilter] = React.useState(initialProduct);
  const [uploadOpen, setUploadOpen] = React.useState(false);
  const [generateOpen, setGenerateOpen] = React.useState(false);
  const [file, setFile] = React.useState<File | null>(null);
  const [productId, setProductId] = React.useState(initialProduct);
  const [genProduct, setGenProduct] = React.useState(initialProduct);
  const [genTool, setGenTool] = React.useState("syft");
  const [genTargetType, setGenTargetType] = React.useState("directory");
  const [genTarget, setGenTarget] = React.useState("");
  const [syncReport, setSyncReport] = React.useState<SyncReport | null>(null);

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const tools = useQuery({
    queryKey: ["sbom-tools"],
    queryFn: () => api.get<ToolStatus[]>("/api/v1/sboms/tools"),
  });

  const sboms = useQuery({
    queryKey: ["sboms", page, productFilter],
    queryFn: () =>
      api.get<Page<SBOM>>("/api/v1/sboms", {
        page,
        page_size: 20,
        product_id: productFilter || undefined,
      }),
  });

  const upload = useMutation({
    mutationFn: async () => {
      if (!file || !productId) throw new Error("Choose a product and a file");
      const form = new FormData();
      form.append("file", file);
      form.append("product_id", productId);
      return api.upload<SBOM>("/api/v1/sboms/upload", form);
    },
    onSuccess: async (sbom) => {
      toast.success(`Parsed ${sbom.component_count} components`);
      setUploadOpen(false);
      setFile(null);
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const generate = useMutation({
    mutationFn: () =>
      api.post<{ sbom: SBOM; generation: Record<string, unknown>; warnings: string[] }>(
        "/api/v1/sboms/generate",
        { tool: genTool, target_type: genTargetType, target: genTarget },
        { product_id: genProduct },
      ),
    onSuccess: async (result) => {
      toast.success(`Generated SBOM with ${result.sbom.component_count} components`);
      result.warnings.forEach((warning) => toast.warning(warning));
      setGenerateOpen(false);
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const sync = useMutation({
    mutationFn: (sbomId: string) =>
      api.post<{ sbom_id: string; report: SyncReport }>("/api/v1/vulnerabilities/sync", {
        sbom_id: sbomId,
        include_nvd: true,
      }),
    onSuccess: async (result) => {
      setSyncReport(result.report);
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Supply chain"
        title="Software bills of materials"
        description="Upload CycloneDX or SPDX documents, or generate an SBOM from an authorised project path with Syft or cdxgen."
        actions={
          can("sbom:write") ? (
            <>
              <Link href="/sboms/compare">
                <Button variant="outline">
                  <GitCompareArrows className="h-4 w-4" /> Compare
                </Button>
              </Link>
              <Button variant="outline" onClick={() => setGenerateOpen(true)}>
                <Wrench className="h-4 w-4" /> Generate
              </Button>
              <Button onClick={() => setUploadOpen(true)}>
                <FileUp className="h-4 w-4" /> Upload SBOM
              </Button>
            </>
          ) : null
        }
      />

      <div className="mb-4 flex flex-col gap-2 sm:flex-row">
        <Select
          className="sm:w-72"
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
        <Button variant="outline" onClick={() => queryClient.invalidateQueries({ queryKey: ["sboms"] })}>
          <RefreshCw className="h-4 w-4" /> Refresh
        </Button>
      </div>

      {sboms.isError ? (
        <ErrorState message={errorMessage(sboms.error)} onRetry={() => sboms.refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Document</TableHead>
                <TableHead>Format</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead className="text-right">Components</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sboms.isLoading ? (
                <TableSkeleton rows={6} columns={7} />
              ) : sboms.data && sboms.data.items.length > 0 ? (
                sboms.data.items.map((sbom) => (
                  <TableRow key={sbom.id}>
                    <TableCell>
                      <Link href={`/sboms/${sbom.id}`} className="text-xs font-medium hover:underline">
                        {sbom.filename ?? `SBOM ${sbom.id.slice(0, 8)}`}
                      </Link>
                      <p className="font-mono text-[10px] text-muted-foreground">{sbom.sha256.slice(0, 16)}…</p>
                    </TableCell>
                    <TableCell className="text-xs uppercase">{sbom.format.replace("-", " ")}</TableCell>
                    <TableCell className="text-xs">{sbom.tool ?? "—"}</TableCell>
                    <TableCell className="text-right tabular-nums">{sbom.component_count}</TableCell>
                    <TableCell>
                      <StatusBadge status={sbom.status} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatDateTime(sbom.created_at)}
                    </TableCell>
                    <TableCell>
                      <div className="flex justify-end gap-1">
                        {can("vulnerability:sync") ? (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => sync.mutate(sbom.id)}
                            loading={sync.isPending && sync.variables === sbom.id}
                          >
                            <Play className="h-3.5 w-3.5" /> Sync
                          </Button>
                        ) : null}
                        <a href={`/api/v1/sboms/${sbom.id}/download`} download>
                          <Button size="icon" variant="ghost" aria-label="Download SBOM">
                            <Download className="h-3.5 w-3.5" />
                          </Button>
                        </a>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={7} message="No SBOMs uploaded for this selection." />
              )}
            </TableBody>
          </Table>
          {sboms.data ? (
            <Pagination page={sboms.data.page} pages={sboms.data.pages} total={sboms.data.total} pageSize={sboms.data.page_size} onPage={setPage} />
          ) : null}
        </div>
      )}

      {!sboms.isLoading && sboms.data?.total === 0 && !productFilter ? (
        <div className="mt-4">
          <EmptyState
            title="No SBOMs yet"
            description="Upload a CycloneDX or SPDX document, or generate one from a project directory inside the configured workspace."
            icon={<Layers className="h-5 w-5" />}
            action={can("sbom:write") ? <Button onClick={() => setUploadOpen(true)}>Upload SBOM</Button> : undefined}
          />
        </div>
      ) : null}

      <Dialog
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        title="Upload SBOM"
        description="CycloneDX JSON/XML and SPDX JSON/tag-value. Maximum size and component limits are enforced by the server."
        footer={
          <>
            <Button variant="outline" onClick={() => setUploadOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => upload.mutate()} loading={upload.isPending} disabled={!file || !productId}>
              Upload and parse
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Product" htmlFor="upload-product">
            <Select id="upload-product" value={productId} onChange={(event) => setProductId(event.target.value)}>
              <option value="">Select a product…</option>
              {(products.data?.items ?? []).map((product) => (
                <option key={product.id} value={product.id}>
                  {product.name} · {product.version}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="SBOM file" htmlFor="upload-file" hint="Accepted: .json, .xml, .cdx, .spdx, .spdx.json">
            <Input
              id="upload-file"
              type="file"
              accept=".json,.xml,.cdx,.spdx,.spdx.json,application/json,application/xml"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </Field>
          <Alert tone="info">
            Uploaded documents are stored as immutable objects with a SHA-256 digest. They are never executed.
          </Alert>
        </div>
      </Dialog>

      <Dialog
        open={generateOpen}
        onClose={() => setGenerateOpen(false)}
        title="Generate SBOM"
        description="Runs a local tool against an authorised path or image inside the configured workspace."
        footer={
          <>
            <Button variant="outline" onClick={() => setGenerateOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => generate.mutate()} loading={generate.isPending} disabled={!genProduct || !genTarget}>
              Generate
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Product" htmlFor="gen-product">
            <Select id="gen-product" value={genProduct} onChange={(event) => setGenProduct(event.target.value)}>
              <option value="">Select a product…</option>
              {(products.data?.items ?? []).map((product) => (
                <option key={product.id} value={product.id}>
                  {product.name}
                </option>
              ))}
            </Select>
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Tool" htmlFor="gen-tool">
              <Select id="gen-tool" value={genTool} onChange={(event) => setGenTool(event.target.value)}>
                <option value="syft">Syft</option>
                <option value="cdxgen">cdxgen</option>
              </Select>
            </Field>
            <Field label="Target type" htmlFor="gen-type">
              <Select id="gen-type" value={genTargetType} onChange={(event) => setGenTargetType(event.target.value)}>
                <option value="directory">Directory</option>
                <option value="file">File</option>
                <option value="image">Container image</option>
              </Select>
            </Field>
          </div>
          <Field
            label="Target"
            htmlFor="gen-target"
            hint="Relative to the configured workspace, for example ./projects/payments"
          >
            <Input id="gen-target" value={genTarget} onChange={(event) => setGenTarget(event.target.value)} placeholder="./projects/payments" />
          </Field>
          <div className="rounded-md border px-3 py-2 text-xs">
            <p className="mb-1.5 font-medium">Tool availability</p>
            {tools.isLoading ? (
              <Skeleton className="h-4 w-40" />
            ) : (
              <ul className="space-y-1 text-muted-foreground">
                {(tools.data ?? []).map((tool) => (
                  <li key={tool.name} className="flex items-center justify-between gap-2">
                    <span className="font-mono">{tool.name}</span>
                    <span className={tool.available ? "text-emerald-500" : "text-amber-500"}>
                      {tool.available ? tool.version ?? "available" : "not installed"}
                    </span>
                  </li>
                ))}
              </ul>
            )}
            <p className="mt-2 text-[11px] text-muted-foreground">
              Install hints are shown in Settings → Integrations when a tool is missing.
            </p>
          </div>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(syncReport)}
        onClose={() => setSyncReport(null)}
        title="Vulnerability sync result"
        description="Public sources were queried for every component in the SBOM."
        footer={<Button onClick={() => setSyncReport(null)}>Close</Button>}
      >
        {syncReport ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {[
                ["Components scanned", syncReport.components_scanned],
                ["Vulnerabilities", syncReport.vulnerabilities_found],
                ["New records", syncReport.new_vulnerabilities],
                ["Associations", syncReport.associations],
                ["KEV matches", syncReport.kev_matches],
                ["Critical", syncReport.critical_findings],
              ].map(([label, value]) => (
                <div key={String(label)} className="rounded-md border px-3 py-2">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</p>
                  <p className="text-lg font-semibold tabular-nums">{String(value)}</p>
                </div>
              ))}
            </div>
            <div>
              <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">Sources</p>
              <ul className="space-y-1 text-xs">
                {syncReport.sources.map((source, index) => (
                  <li key={`${source.source}-${index}`} className="flex items-center justify-between gap-2 rounded border px-2.5 py-1.5">
                    <span className="font-mono uppercase">{source.source}</span>
                    <span className={source.available ? (source.stale ? "text-amber-500" : "text-emerald-500") : "text-rose-500"}>
                      {source.available ? (source.stale ? "cached (stale)" : "live") : "unavailable"}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
            {syncReport.errors.length > 0 ? (
              <Alert tone="warning" title="Source warnings">
                <ul className="list-disc space-y-1 pl-4">
                  {syncReport.errors.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              </Alert>
            ) : null}
            <p className="text-[11px] text-muted-foreground">
              Duration {Math.round(syncReport.duration_ms)} ms. {humanise("assessments generated")} — review them in
              Exploitability.
            </p>
          </div>
        ) : null}
      </Dialog>
    </div>
  );
}

export default function SbomsPage() {
  return (
    <React.Suspense fallback={<Skeleton className="h-64" />}>
      <SbomsView />
    </React.Suspense>
  );
}
