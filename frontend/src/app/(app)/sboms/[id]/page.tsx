"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Download, Search } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import type { Component, Page, SBOM } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Input } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { Chip, ErrorState, KeyValue, LoadingPanel, PageHeader, Pagination, StatusBadge } from "@/components/ui/states";

export default function SbomDetailPage() {
  const params = useParams<{ id: string }>();
  const sbomId = params.id;
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [debounced, setDebounced] = React.useState("");
  const [ecosystem, setEcosystem] = React.useState("");

  React.useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const sbom = useQuery({
    queryKey: ["sbom", sbomId],
    queryFn: () => api.get<SBOM>(`/api/v1/sboms/${sbomId}`),
  });

  const components = useQuery({
    queryKey: ["sbom", sbomId, "components", page, debounced, ecosystem],
    queryFn: () =>
      api.get<Page<Component>>(`/api/v1/sboms/${sbomId}/components`, {
        page,
        page_size: 25,
        q: debounced || undefined,
        ecosystem: ecosystem || undefined,
      }),
  });

  if (sbom.isLoading) return <LoadingPanel rows={6} />;
  if (sbom.isError || !sbom.data) {
    return <ErrorState message={errorMessage(sbom.error)} onRetry={() => sbom.refetch()} />;
  }
  const data = sbom.data;
  const ecosystems = Array.from(new Set((components.data?.items ?? []).map((item) => item.ecosystem).filter(Boolean)));

  return (
    <div>
      <Link href="/sboms" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> All SBOMs
      </Link>

      <PageHeader
        eyebrow={`${data.format.replace("-", " ")} · ${data.spec_version ?? "unspecified version"}`}
        title={data.filename ?? "SBOM document"}
        description={`Parsed ${formatDateTime(data.parsed_at ?? data.created_at)} · ${data.component_count} components`}
        actions={
          <>
            <Link href={`/products/${data.product_id}`}>
              <Button variant="outline">View product</Button>
            </Link>
            <a href={`/api/v1/sboms/${data.id}/download`} download>
              <Button>
                <Download className="h-4 w-4" /> Download original
              </Button>
            </a>
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Document metadata</CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-8 sm:grid-cols-2">
              <KeyValue label="Status">
                <StatusBadge status={data.status} />
              </KeyValue>
              <KeyValue label="Source">{data.source}</KeyValue>
              <KeyValue label="Tool">{data.tool ? `${data.tool}${data.tool_version ? ` ${data.tool_version}` : ""}` : "—"}</KeyValue>
              <KeyValue label="Serial number">{data.serial_number ?? "—"}</KeyValue>
              <KeyValue label="Size">{`${(data.size_bytes / 1024).toFixed(1)} KB`}</KeyValue>
              <KeyValue label="Components">{data.component_count}</KeyValue>
              <KeyValue label="SHA-256">
                <span className="break-all font-mono text-[11px]">{data.sha256}</span>
              </KeyValue>
              <KeyValue label="Uploaded">{formatDateTime(data.created_at)}</KeyValue>
            </dl>
            {data.error ? <p className="mt-3 text-xs text-destructive">{data.error}</p> : null}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Integrity</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs text-muted-foreground">
            <p>
              The uploaded document is stored unchanged and addressed by its SHA-256 digest. Use the download
              action to compare it with your own copy.
            </p>
            <p className="font-mono text-[10px] break-all">{data.sha256}</p>
            {data.metadata_extra?.demo ? <Badge tone="warning">Demo content</Badge> : null}
          </CardContent>
        </Card>
      </div>

      <div className="mt-6">
        <Card>
          <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Component inventory</CardTitle>
              <p className="text-xs text-muted-foreground">Normalised packages with purl, ecosystem, licences and hashes.</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  className="w-56 pl-8"
                  placeholder="Search component or purl"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setPage(1);
                  }}
                  aria-label="Search components"
                />
              </div>
              <select
                className="h-9 rounded-md border border-input bg-background px-3 text-sm"
                value={ecosystem}
                onChange={(event) => {
                  setEcosystem(event.target.value);
                  setPage(1);
                }}
                aria-label="Filter by ecosystem"
              >
                <option value="">All ecosystems</option>
                {ecosystems.map((item) => (
                  <option key={item} value={item as string}>
                    {item}
                  </option>
                ))}
              </select>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Component</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Ecosystem</TableHead>
                  <TableHead>Licence</TableHead>
                  <TableHead>Direct</TableHead>
                  <TableHead>Purl</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {components.isLoading ? (
                  <TableSkeleton rows={8} columns={6} />
                ) : components.data && components.data.items.length > 0 ? (
                  components.data.items.map((component) => (
                    <TableRow key={component.id}>
                      <TableCell className="text-xs font-medium">{component.name}</TableCell>
                      <TableCell className="font-mono text-xs">{component.version ?? "—"}</TableCell>
                      <TableCell className="text-xs">{component.ecosystem ?? "—"}</TableCell>
                      <TableCell className="max-w-[160px] truncate text-xs text-muted-foreground">
                        {component.licenses.length ? component.licenses.join(", ") : "—"}
                      </TableCell>
                      <TableCell>{component.is_direct ? <Badge tone="success">Direct</Badge> : <span className="text-xs text-muted-foreground">Transitive</span>}</TableCell>
                      <TableCell className="max-w-[280px]">
                        {component.purl ? <Chip className="block max-w-[280px] truncate">{component.purl}</Chip> : "—"}
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={6} message="No components match the current filters." />
                )}
              </TableBody>
            </Table>
            {components.data ? (
              <Pagination
                page={components.data.page}
                pages={components.data.pages}
                total={components.data.total}
                pageSize={components.data.page_size}
                onPage={setPage}
              />
            ) : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
