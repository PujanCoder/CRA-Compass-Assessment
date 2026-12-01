"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import type { VulnerabilityDetail } from "@/lib/types";
import { formatDate, formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Disclaimer, ErrorState, KeyValue, LoadingPanel, PageHeader, SeverityBadge, StatusBadge } from "@/components/ui/states";

export default function VulnerabilityDetailPage() {
  const params = useParams<{ id: string }>();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["vulnerability", params.id],
    queryFn: () => api.get<VulnerabilityDetail>(`/api/v1/vulnerabilities/${params.id}`),
  });

  if (isLoading) return <LoadingPanel rows={6} />;
  if (isError || !data) return <ErrorState message={errorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div>
      <Link href="/vulnerabilities" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> All vulnerabilities
      </Link>

      <PageHeader
        eyebrow={`${data.primary_source ?? "source"} · ${data.data_sources.join(", ")}`}
        title={data.canonical_id}
        description={data.summary ?? "No summary was provided by the source."}
        actions={
          <>
            <SeverityBadge severity={data.severity} />
            {data.is_known_exploited ? <Badge tone="danger">Known exploited</Badge> : null}
          </>
        }
      />

      {data.is_known_exploited ? (
        <div className="mb-4">
          <Alert tone="danger" title="Listed in the CISA KEV catalogue">
            {data.kev_required_action ?? "Apply vendor mitigations."}
            {data.kev_due_date ? ` Remediation due ${formatDate(data.kev_due_date)}.` : ""}
          </Alert>
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Description</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="whitespace-pre-line text-sm leading-relaxed text-muted-foreground">
              {data.details ?? data.summary ?? "No detailed description available."}
            </p>
            {data.references.length > 0 ? (
              <div className="mt-4">
                <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">References</p>
                <ul className="space-y-1">
                  {data.references.slice(0, 12).map((reference, index) => (
                    <li key={`${reference.url}-${index}`} className="truncate text-xs">
                      {reference.url ? (
                        <a
                          href={reference.url}
                          target="_blank"
                          rel="noopener noreferrer nofollow"
                          className="inline-flex items-center gap-1 text-primary hover:underline"
                        >
                          <ExternalLink className="h-3 w-3" /> {reference.url}
                        </a>
                      ) : (
                        <span className="text-muted-foreground">{reference.type ?? "reference"}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Scoring and provenance</CardTitle>
          </CardHeader>
          <CardContent>
            <dl>
              <KeyValue label="CVSS score">
                {data.cvss_score !== null ? `${data.cvss_score.toFixed(1)} (${data.cvss_version ?? "v3"})` : "—"}
              </KeyValue>
              <KeyValue label="CVSS vector">
                <span className="break-all font-mono text-[11px]">{data.cvss_vector ?? "—"}</span>
              </KeyValue>
              <KeyValue label="EPSS">
                {data.epss_score !== null
                  ? `${(data.epss_score * 100).toFixed(2)}% (percentile ${((data.epss_percentile ?? 0) * 100).toFixed(1)}%)`
                  : "—"}
              </KeyValue>
              <KeyValue label="EPSS retrieved">{formatDate(data.epss_date)}</KeyValue>
              <KeyValue label="Published">{formatDate(data.published_at)}</KeyValue>
              <KeyValue label="Last modified">{formatDate(data.modified_at)}</KeyValue>
              <KeyValue label="Aliases">
                <span className="font-mono text-[11px]">{data.aliases.length ? data.aliases.join(", ") : "—"}</span>
              </KeyValue>
              <KeyValue label="Fixed versions">
                <span className="font-mono text-[11px]">{data.fixed_versions.length ? data.fixed_versions.join(", ") : "not published"}</span>
              </KeyValue>
              <KeyValue label="Last synced">{formatDateTime(data.last_synced_at)}</KeyValue>
            </dl>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Affected products and components</CardTitle>
            <p className="text-xs text-muted-foreground">Association does not imply exploitability in your product.</p>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Component</TableHead>
                  <TableHead>Installed</TableHead>
                  <TableHead>Fixed</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.product_matches.length > 0 ? (
                  data.product_matches.map((match) => (
                    <TableRow key={match.id}>
                      <TableCell>
                        <Link href={`/products/${match.product_id}`} className="text-xs font-medium hover:underline">
                          {match.component_name ?? "component"}
                        </Link>
                        <p className="font-mono text-[10px] text-muted-foreground">{match.matched_range ?? "range unknown"}</p>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{match.installed_version ?? "—"}</TableCell>
                      <TableCell className="font-mono text-xs">{match.fixed_version ?? "—"}</TableCell>
                      <TableCell>
                        <StatusBadge status={match.status} />
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={4} message="No product association recorded." />
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Assessments</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Status</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Reachability</TableHead>
                  <TableHead>Review</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.assessments.length > 0 ? (
                  data.assessments.map((assessment) => (
                    <TableRow key={assessment.id}>
                      <TableCell>
                        <StatusBadge status={assessment.status} />
                      </TableCell>
                      <TableCell className="text-xs capitalize">{assessment.confidence}</TableCell>
                      <TableCell className="text-xs">{humanise(assessment.reachability)}</TableCell>
                      <TableCell>
                        <StatusBadge status={assessment.review_status} />
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={4} message="No assessment recorded yet." />
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4">
        <Card>
          <CardHeader>
            <CardTitle>Source records</CardTitle>
            <p className="text-xs text-muted-foreground">Original identifiers and payload digests retained per source.</p>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Source</TableHead>
                  <TableHead>Source identifier</TableHead>
                  <TableHead>Fetched</TableHead>
                  <TableHead>Payload hash</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.source_records.length > 0 ? (
                  data.source_records.map((record) => (
                    <TableRow key={`${record.source}-${record.source_id}`}>
                      <TableCell className="text-xs uppercase">{record.source}</TableCell>
                      <TableCell className="font-mono text-xs">{record.source_id}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{formatDateTime(record.fetched_at)}</TableCell>
                      <TableCell className="font-mono text-[10px] text-muted-foreground">
                        {record.payload_hash ? `${record.payload_hash.slice(0, 24)}…` : "—"}
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={4} message="No source records stored." />
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4">
        <Disclaimer>
          Vulnerability data is attributed to the public source that reported it and may be stale when the
          platform is offline. A KEV listing means exploitation has been observed in the wild; it does not by
          itself establish that your product is exploitable.
        </Disclaimer>
      </div>
    </div>
  );
}
