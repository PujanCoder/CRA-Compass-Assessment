"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Archive, ArrowLeft, Plus, RefreshCw, Trash2, Upload } from "lucide-react";

import { useAuth } from "@/components/auth";
import { CraProfilePanel } from "@/components/cra/cra-profile-panel";
import { ReleaseGatePanel } from "@/components/cra/release-gate-panel";
import { ProductIntelligence } from "@/components/intelligence/product-intelligence";
import { api, errorMessage } from "@/lib/api";
import type {
  Page,
  Product,
  ProductCompliance,
  ProductVulnerability,
  ProductVersion,
  SBOM,
} from "@/lib/types";
import { formatDate, formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Progress } from "@/components/ui/primitives";
import { ConfirmDialog, Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  Disclaimer,
  EmptyState,
  ErrorState,
  KeyValue,
  LoadingPanel,
  PageHeader,
  SeverityBadge,
  StatCard,
  StatusBadge,
  Tabs,
} from "@/components/ui/states";

type TabValue =
  | "overview"
  | "intelligence"
  | "cra"
  | "release"
  | "versions"
  | "sboms"
  | "vulnerabilities"
  | "compliance"
  | "history";

export default function ProductDetailPage() {
  const params = useParams<{ id: string }>();
  const productId = params.id;
  const { can } = useAuth();
  const router = useRouter();
  const queryClient = useQueryClient();
  const [tab, setTab] = React.useState<TabValue>("overview");
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const [versionOpen, setVersionOpen] = React.useState(false);
  const [versionValue, setVersionValue] = React.useState("");

  const product = useQuery({
    queryKey: ["product", productId],
    queryFn: () => api.get<Product>(`/api/v1/products/${productId}`),
  });

  const versions = useQuery({
    queryKey: ["product", productId, "versions"],
    queryFn: () => api.get<ProductVersion[]>(`/api/v1/products/${productId}/versions`),
  });

  const sboms = useQuery({
    queryKey: ["sboms", { product_id: productId }],
    queryFn: () => api.get<Page<SBOM>>("/api/v1/sboms", { product_id: productId, page_size: 50 }),
  });

  const findings = useQuery({
    queryKey: ["product", productId, "vulnerabilities"],
    queryFn: () =>
      api.get<Page<ProductVulnerability>>(`/api/v1/products/${productId}/vulnerabilities`, { page_size: 100 }),
  });

  const compliance = useQuery({
    queryKey: ["product", productId, "compliance"],
    queryFn: () => api.get<ProductCompliance>(`/api/v1/products/${productId}/compliance`),
    enabled: tab === "compliance",
  });

  const history = useQuery({
    queryKey: ["product", productId, "history"],
    queryFn: () =>
      api.get<{ id: string; action: string; actor_email: string | null; created_at: string; changes: Record<string, unknown> }[]>(
        `/api/v1/products/${productId}/history`,
      ),
    enabled: tab === "history",
  });

  const archive = useMutation({
    mutationFn: () => api.post(`/api/v1/products/${productId}/archive`),
    onSuccess: async () => {
      toast.success("Product archived");
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const remove = useMutation({
    mutationFn: () => api.del(`/api/v1/products/${productId}`),
    onSuccess: async () => {
      toast.success("Product deleted");
      router.push("/products");
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const addVersion = useMutation({
    mutationFn: (version: string) =>
      api.post(`/api/v1/products/${productId}/versions`, { version, is_current: true }),
    onSuccess: async () => {
      toast.success("Version recorded");
      setVersionOpen(false);
      setVersionValue("");
      await queryClient.invalidateQueries({ queryKey: ["product", productId] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  if (product.isLoading) return <LoadingPanel rows={6} />;
  if (product.isError || !product.data) {
    return <ErrorState message={errorMessage(product.error)} onRetry={() => product.refetch()} />;
  }

  const data = product.data;
  const items = findings.data?.items ?? [];
  const critical = items.filter((item) => item.vulnerability?.severity === "critical").length;
  const kev = items.filter((item) => item.vulnerability?.is_known_exploited).length;

  return (
    <div>
      <Link href="/products" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> All products
      </Link>

      <PageHeader
        eyebrow={data.manufacturer ?? "Product"}
        title={data.name}
        description={data.description ?? "No description recorded."}
        actions={
          <>
            <Button variant="outline" onClick={() => queryClient.invalidateQueries()}>
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
            {can("sbom:write") ? (
              <Link href={`/sboms?product=${productId}`}>
                <Button>
                  <Upload className="h-4 w-4" /> Upload SBOM
                </Button>
              </Link>
            ) : null}
            {can("product:write") ? (
              <>
                <Button variant="outline" onClick={() => setVersionOpen(true)}>
                  <Plus className="h-4 w-4" /> Version
                </Button>
                <Button variant="outline" onClick={() => archive.mutate()} loading={archive.isPending}>
                  <Archive className="h-4 w-4" /> Archive
                </Button>
                <Button variant="ghost" onClick={() => setConfirmDelete(true)} aria-label="Delete product">
                  <Trash2 className="h-4 w-4 text-destructive" />
                </Button>
              </>
            ) : null}
          </>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Status" value={<span className="text-lg capitalize">{data.status}</span>} hint={`Version ${data.version}`} />
        <StatCard label="SBOMs" value={data.sbom_count} hint={`${data.operating_systems.join(", ") || "no OS recorded"}`} />
        <StatCard label="Findings" value={data.vulnerability_count} hint={`${critical} critical · ${kev} KEV`} tone={critical ? "danger" : "default"} />
        <StatCard label="Open assessments" value={data.open_assessments} hint="Awaiting review" tone={data.open_assessments ? "warning" : "default"} />
      </div>

      <div className="mt-6">
        <Tabs<TabValue>
          value={tab}
          onChange={setTab}
          options={[
            { value: "overview", label: "Overview" },
            { value: "intelligence", label: "Risk & attack surface" },
            { value: "cra", label: "CRA applicability" },
            { value: "release", label: "Release gate" },
            { value: "versions", label: "Versions", count: versions.data?.length },
            { value: "sboms", label: "SBOMs", count: sboms.data?.total },
            { value: "vulnerabilities", label: "Vulnerabilities", count: findings.data?.total },
            { value: "compliance", label: "CRA compliance" },
            { value: "history", label: "History" },
          ]}
        />
      </div>

      <div className="mt-4">
        {tab === "overview" ? (
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Product record</CardTitle>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-x-8 sm:grid-cols-2">
                  <KeyValue label="Manufacturer">{data.manufacturer ?? "—"}</KeyValue>
                  <KeyValue label="Version">{data.version}</KeyValue>
                  <KeyValue label="Category">{data.category ?? "—"}</KeyValue>
                  <KeyValue label="Deployment model">{data.deployment_model ?? "—"}</KeyValue>
                  <KeyValue label="Operating systems">{data.operating_systems.join(", ") || "—"}</KeyValue>
                  <KeyValue label="Development environment">{data.development_environment ?? "—"}</KeyValue>
                  <KeyValue label="Technical contact">{data.technical_contact ?? "—"}</KeyValue>
                  <KeyValue label="Release date">{formatDate(data.release_date)}</KeyValue>
                  <KeyValue label="Created">{formatDateTime(data.created_at)}</KeyValue>
                  <KeyValue label="Updated">{formatDateTime(data.updated_at)}</KeyValue>
                </dl>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Next actions</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                {data.sbom_count === 0 ? (
                  <Alert tone="warning">Attach an SBOM to start vulnerability correlation.</Alert>
                ) : null}
                {data.vulnerability_count > 0 && data.open_assessments > 0 ? (
                  <Alert tone="info">
                    {data.open_assessments} assessment(s) await review.{" "}
                    <Link href="/assessments" className="font-medium underline">
                      Open queue
                    </Link>
                  </Alert>
                ) : null}
                {data.vulnerability_count === 0 && data.sbom_count > 0 ? (
                  <Alert tone="info">Run a vulnerability sync from the SBOM page to query public sources.</Alert>
                ) : null}
                <div className="rounded-md border px-3 py-2">
                  <p className="font-medium">Regulatory evidence</p>
                  <p className="mt-1 text-muted-foreground">
                    Map this product to CRA requirements and attach evidence before an incident occurs.
                  </p>
                  <Link href="/compliance" className="mt-2 inline-block text-primary hover:underline">
                    Open CRA compliance →
                  </Link>
                </div>
              </CardContent>
            </Card>
          </div>
        ) : null}

        {tab === "intelligence" ? (
          <ProductIntelligence productId={productId} canWrite={can("product:write")} />
        ) : null}

        {tab === "cra" ? <CraProfilePanel productId={productId} /> : null}

        {tab === "release" ? (
          <ReleaseGatePanel productId={productId} defaultVersion={product.data?.version} />
        ) : null}

        {tab === "versions" ? (
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>Versions</CardTitle>
              {can("product:write") ? (
                <Button size="sm" variant="outline" onClick={() => setVersionOpen(true)}>
                  <Plus className="h-3.5 w-3.5" /> Add version
                </Button>
              ) : null}
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Version</TableHead>
                    <TableHead>Release date</TableHead>
                    <TableHead>Current</TableHead>
                    <TableHead>Notes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {versions.data && versions.data.length > 0 ? (
                    versions.data.map((version) => (
                      <TableRow key={version.id}>
                        <TableCell className="font-mono text-xs">{version.version}</TableCell>
                        <TableCell className="text-xs">{formatDate(version.release_date)}</TableCell>
                        <TableCell>{version.is_current ? <Badge tone="success">Current</Badge> : "—"}</TableCell>
                        <TableCell className="text-xs text-muted-foreground">{version.notes ?? "—"}</TableCell>
                      </TableRow>
                    ))
                  ) : (
                    <TableEmpty colSpan={4} message="No versions recorded beyond the product version." />
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        ) : null}

        {tab === "sboms" ? (
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>SBOM documents</CardTitle>
              {can("sbom:write") ? (
                <Link href={`/sboms?product=${productId}`}>
                  <Button size="sm" variant="outline">
                    <Upload className="h-3.5 w-3.5" /> Upload
                  </Button>
                </Link>
              ) : null}
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Format</TableHead>
                    <TableHead>File</TableHead>
                    <TableHead className="text-right">Components</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sboms.data && sboms.data.items.length > 0 ? (
                    sboms.data.items.map((sbom) => (
                      <TableRow key={sbom.id}>
                        <TableCell className="text-xs uppercase">{sbom.format}</TableCell>
                        <TableCell>
                          <Link href={`/sboms/${sbom.id}`} className="text-xs font-medium hover:underline">
                            {sbom.filename ?? sbom.id.slice(0, 8)}
                          </Link>
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{sbom.component_count}</TableCell>
                        <TableCell>
                          <StatusBadge status={sbom.status} />
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">{formatDateTime(sbom.created_at)}</TableCell>
                      </TableRow>
                    ))
                  ) : (
                    <TableEmpty colSpan={5} message="No SBOM attached yet." />
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        ) : null}

        {tab === "vulnerabilities" ? (
          <Card>
            <CardHeader>
              <CardTitle>Correlated vulnerabilities</CardTitle>
              <p className="text-xs text-muted-foreground">
                A record here means a component association. Exploitability is decided on the assessment page.
              </p>
            </CardHeader>
            <CardContent className="p-0">
              {items.length === 0 ? (
                <EmptyState
                  title="No vulnerabilities correlated"
                  description="Run a sync from an SBOM to query OSV, KEV and EPSS. Offline mode replays cached intelligence."
                />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Identifier</TableHead>
                      <TableHead>Component</TableHead>
                      <TableHead>Installed</TableHead>
                      <TableHead>Fixed</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>KEV</TableHead>
                      <TableHead>Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {items.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell>
                          <Link href={`/vulnerabilities/${item.vulnerability_id}`} className="font-mono text-xs font-medium hover:underline">
                            {item.vulnerability?.canonical_id ?? item.vulnerability_id.slice(0, 8)}
                          </Link>
                        </TableCell>
                        <TableCell className="text-xs">{item.component_name}</TableCell>
                        <TableCell className="font-mono text-xs">{item.installed_version ?? "—"}</TableCell>
                        <TableCell className="font-mono text-xs">{item.fixed_version ?? "—"}</TableCell>
                        <TableCell>
                          <SeverityBadge severity={item.vulnerability?.severity ?? "unknown"} />
                        </TableCell>
                        <TableCell>
                          {item.vulnerability?.is_known_exploited ? <Badge tone="danger">KEV</Badge> : "—"}
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.status} />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        ) : null}

        {tab === "compliance" ? (
          compliance.isLoading ? (
            <LoadingPanel rows={5} />
          ) : compliance.data ? (
            <Card>
              <CardHeader>
                <CardTitle>CRA requirement coverage</CardTitle>
                <p className="text-xs text-muted-foreground">
                  {compliance.data.summary.compliant ?? 0} compliant of {compliance.data.summary.total} requirements
                </p>
              </CardHeader>
              <CardContent className="space-y-3">
                <Progress
                  value={
                    compliance.data.summary.total
                      ? ((compliance.data.summary.compliant ?? 0) / compliance.data.summary.total) * 100
                      : 0
                  }
                />
                <div className="flex flex-wrap gap-2">
                  {Object.entries(compliance.data.summary)
                    .filter(([key]) => key !== "total")
                    .map(([status, count]) => (
                      <span key={status} className="flex items-center gap-1.5 text-xs">
                        <StatusBadge status={status} /> <span className="tabular-nums text-muted-foreground">{count}</span>
                      </span>
                    ))}
                </div>
                <Disclaimer>{compliance.data.disclaimer}</Disclaimer>
                <Link href="/compliance" className="inline-block text-sm font-medium text-primary hover:underline">
                  Open the compliance workspace →
                </Link>
              </CardContent>
            </Card>
          ) : (
            <ErrorState message={errorMessage(compliance.error)} onRetry={() => compliance.refetch()} />
          )
        ) : null}

        {tab === "history" ? (
          <Card>
            <CardHeader>
              <CardTitle>Change history</CardTitle>
              <p className="text-xs text-muted-foreground">Append-only audit entries scoped to this product.</p>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>When</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Actor</TableHead>
                    <TableHead>Changes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {history.data && history.data.length > 0 ? (
                    history.data.map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                          {formatDateTime(entry.created_at)}
                        </TableCell>
                        <TableCell className="text-xs font-medium">{humanise(entry.action)}</TableCell>
                        <TableCell className="text-xs">{entry.actor_email ?? "system"}</TableCell>
                        <TableCell className="max-w-md truncate font-mono text-[10px] text-muted-foreground">
                          {JSON.stringify(entry.changes)}
                        </TableCell>
                      </TableRow>
                    ))
                  ) : (
                    <TableEmpty colSpan={4} message="No recorded changes." />
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        ) : null}
      </div>

      <ConfirmDialog
        open={confirmDelete}
        onClose={() => setConfirmDelete(false)}
        onConfirm={() => remove.mutate()}
        title="Delete product"
        description="This removes the product and its associated SBOMs, findings and assessments. Audit records are retained. This cannot be undone."
        confirmLabel="Delete product"
        destructive
        loading={remove.isPending}
      />

      <Dialog
        open={versionOpen}
        onClose={() => setVersionOpen(false)}
        title="Add product version"
        size="sm"
        footer={
          <>
            <Button variant="outline" onClick={() => setVersionOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => addVersion.mutate(versionValue)} loading={addVersion.isPending} disabled={!versionValue.trim()}>
              Save version
            </Button>
          </>
        }
      >
        <label className="text-xs font-medium uppercase tracking-wide text-muted-foreground" htmlFor="version-input">
          Version
        </label>
        <input
          id="version-input"
          className="mt-1.5 flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
          value={versionValue}
          onChange={(event) => setVersionValue(event.target.value)}
          placeholder="1.2.0"
        />
      </Dialog>
    </div>
  );
}
