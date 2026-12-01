"use client";

import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import type { Page, Product, Vulnerability } from "@/lib/types";
import { formatDate } from "@/lib/utils";
import { Badge, Button, Input, Select } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader, Pagination, SeverityBadge, Tabs } from "@/components/ui/states";

type SortKey = "cvss" | "epss" | "published" | "identifier";

export default function VulnerabilitiesPage() {
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [debounced, setDebounced] = React.useState("");
  const [severity, setSeverity] = React.useState("");
  const [productId, setProductId] = React.useState("");
  const [kevOnly, setKevOnly] = React.useState(false);
  const [sort, setSort] = React.useState<SortKey>("cvss");

  React.useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const products = useQuery({
    queryKey: ["products", "options"],
    queryFn: () => api.get<Page<Product>>("/api/v1/products", { page_size: 100 }),
  });

  const vulnerabilities = useQuery({
    queryKey: ["vulnerabilities", page, debounced, severity, productId, kevOnly, sort],
    queryFn: () =>
      api.get<Page<Vulnerability>>("/api/v1/vulnerabilities", {
        page,
        page_size: 25,
        q: debounced || undefined,
        severity: severity || undefined,
        product_id: productId || undefined,
        known_exploited: kevOnly ? true : undefined,
        sort,
        order: "desc",
      }),
  });

  const resetPage = () => setPage(1);

  return (
    <div>
      <PageHeader
        eyebrow="Intelligence"
        title="Vulnerability intelligence"
        description="Normalised records from OSV, NVD, CISA KEV and FIRST EPSS. Provenance is preserved for every entry."
        actions={
          <Link href="/sboms">
            <Button variant="outline">Run a sync from an SBOM</Button>
          </Link>
        }
      />

      <div className="mb-4 space-y-3">
        <div className="flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder="Search CVE, GHSA or summary"
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                resetPage();
              }}
              aria-label="Search vulnerabilities"
            />
          </div>
          <Select
            className="sm:w-44"
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value);
              resetPage();
            }}
            aria-label="Filter by severity"
          >
            <option value="">All severities</option>
            {["critical", "high", "medium", "low", "none", "unknown"].map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </Select>
          <Select
            className="sm:w-56"
            value={productId}
            onChange={(event) => {
              setProductId(event.target.value);
              resetPage();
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
          <Select
            className="sm:w-44"
            value={sort}
            onChange={(event) => setSort(event.target.value as SortKey)}
            aria-label="Sort vulnerabilities"
          >
            <option value="cvss">Sort by CVSS</option>
            <option value="epss">Sort by EPSS</option>
            <option value="published">Sort by published</option>
            <option value="identifier">Sort by identifier</option>
          </Select>
        </div>
        <Tabs<"all" | "kev">
          value={kevOnly ? "kev" : "all"}
          onChange={(value) => {
            setKevOnly(value === "kev");
            resetPage();
          }}
          options={[
            { value: "all", label: "All findings", count: vulnerabilities.data?.total },
            { value: "kev", label: "Known exploited (KEV)" },
          ]}
          className="w-fit"
        />
      </div>

      {vulnerabilities.isError ? (
        <ErrorState message={errorMessage(vulnerabilities.error)} onRetry={() => vulnerabilities.refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Identifier</TableHead>
                <TableHead>Summary</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead className="text-right">CVSS</TableHead>
                <TableHead className="text-right">EPSS</TableHead>
                <TableHead>Exploited</TableHead>
                <TableHead>Fixed in</TableHead>
                <TableHead>Sources</TableHead>
                <TableHead>Published</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vulnerabilities.isLoading ? (
                <TableSkeleton rows={8} columns={9} />
              ) : vulnerabilities.data && vulnerabilities.data.items.length > 0 ? (
                vulnerabilities.data.items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <Link href={`/vulnerabilities/${item.id}`} className="font-mono text-xs font-medium hover:underline">
                        {item.canonical_id}
                      </Link>
                    </TableCell>
                    <TableCell className="max-w-md">
                      <p className="line-clamp-2 text-xs text-muted-foreground">{item.summary ?? "No summary provided by the source."}</p>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={item.severity} />
                    </TableCell>
                    <TableCell className="text-right tabular-nums text-xs">{item.cvss_score?.toFixed(1) ?? "—"}</TableCell>
                    <TableCell className="text-right tabular-nums text-xs">
                      {item.epss_score !== null ? `${(item.epss_score * 100).toFixed(1)}%` : "—"}
                    </TableCell>
                    <TableCell>
                      {item.is_known_exploited ? <Badge tone="danger">KEV</Badge> : <span className="text-xs text-muted-foreground">—</span>}
                    </TableCell>
                    <TableCell className="max-w-[160px] truncate font-mono text-[11px]">
                      {item.fixed_versions.length ? item.fixed_versions.slice(0, 2).join(", ") : "—"}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {item.data_sources.map((source) => (
                          <Badge key={source} tone="outline" className="text-[10px] uppercase">
                            {source}
                          </Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDate(item.published_at)}</TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={9} message="No vulnerabilities match the current filters." />
              )}
            </TableBody>
          </Table>
          {vulnerabilities.data ? (
            <Pagination
              page={vulnerabilities.data.page}
              pages={vulnerabilities.data.pages}
              total={vulnerabilities.data.total}
              pageSize={vulnerabilities.data.page_size}
              onPage={setPage}
            />
          ) : null}
        </div>
      )}

      {!vulnerabilities.isLoading && vulnerabilities.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="No vulnerability records"
            description="Upload an SBOM and run a sync. If the sources are unreachable, cached intelligence is replayed and staleness is reported."
          />
        </div>
      ) : null}
    </div>
  );
}
