"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, FileJson, ListChecks } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import { humanise } from "@/lib/utils";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Progress } from "@/components/ui/primitives";
import { ErrorState, StatCard } from "@/components/ui/states";

type Gap = {
  requirement_id: string;
  reference: string;
  title: string;
  status: string;
  verification_level: string;
  evidence_linked: number;
  responsible_person: string | null;
  required_evidence: string[];
  source_url: string | null;
};

type Readiness = {
  product_id: string;
  product: string;
  total_requirements: number;
  evidence_linked: number;
  evidence_completeness_percent: number;
  verification_levels: Record<string, number>;
  gap_count: number;
  gaps: Gap[];
  note: string;
  disclaimer: string;
};

export function ComplianceReadiness({ productId }: { productId: string }) {
  const readiness = useQuery({
    queryKey: ["product", productId, "compliance-readiness"],
    queryFn: () => api.get<Readiness>(`/api/v1/products/${productId}/compliance/readiness`),
    enabled: Boolean(productId),
  });

  if (readiness.isLoading) return <div className="skeleton h-40 w-full rounded-lg" />;
  if (readiness.isError || !readiness.data) {
    return <ErrorState message={errorMessage(readiness.error)} onRetry={() => readiness.refetch()} />;
  }

  const data = readiness.data;
  const base = `/api/v1/products/${productId}/compliance/export`;

  return (
    <Card>
      <CardHeader className="flex-row items-start justify-between gap-3">
        <div>
          <CardTitle className="flex items-center gap-2">
            <ListChecks className="h-4 w-4" /> Readiness
          </CardTitle>
          <p className="text-xs text-muted-foreground">
            Derived from recorded mappings and linked evidence. This is not a certification.
          </p>
        </div>
        <div className="flex shrink-0 gap-1">
          <a href={`${base}?format=json`} download={`compliance-${productId}.json`}>
            <Button variant="outline" size="sm">
              <FileJson className="h-3.5 w-3.5" /> JSON
            </Button>
          </a>
          <a href={`${base}?format=csv`} download={`compliance-${productId}.csv`}>
            <Button variant="outline" size="sm">
              <Download className="h-3.5 w-3.5" /> CSV
            </Button>
          </a>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard label="Requirements" value={data.total_requirements} />
          <StatCard label="Open gaps" value={data.gap_count} tone={data.gap_count ? "warning" : "success"} />
          <StatCard label="Evidence linked" value={data.evidence_linked} hint="Records attached to a requirement" />
          <StatCard label="Evidence coverage" value={`${data.evidence_completeness_percent}%`} />
        </div>
        <div>
          <div className="mb-1 flex items-center justify-between text-[11px] text-muted-foreground">
            <span>Evidence completeness</span>
            <span className="tabular-nums">{data.evidence_completeness_percent}%</span>
          </div>
          <Progress value={data.evidence_completeness_percent} />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {Object.entries(data.verification_levels).map(([level, count]) => (
            <Badge key={level} tone="outline">
              {humanise(level)} · {count}
            </Badge>
          ))}
        </div>
        {data.gaps.length > 0 ? (
          <div>
            <p className="mb-1.5 text-[11px] uppercase tracking-wider text-muted-foreground">
              Open gaps (showing {Math.min(20, data.gaps.length)} of {data.gap_count})
            </p>
            <ul className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
              {data.gaps.slice(0, 20).map((gap) => (
                <li key={gap.requirement_id} className="rounded-md border px-2 py-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px]">{gap.reference}</span>
                    <Badge tone={gap.status === "not_assessed" ? "outline" : "warning"}>{humanise(gap.status)}</Badge>
                  </div>
                  <p className="truncate text-[11px]">{gap.title}</p>
                  {gap.required_evidence.length > 0 ? (
                    <p className="truncate text-[10px] text-muted-foreground">
                      Expected: {gap.required_evidence.join(", ")}
                    </p>
                  ) : null}
                  {gap.source_url ? (
                    <a
                      href={gap.source_url}
                      target="_blank"
                      rel="noopener noreferrer nofollow"
                      className="text-[10px] text-primary hover:underline"
                    >
                      EUR-Lex source
                    </a>
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="text-xs text-emerald-500">No open gaps recorded for this product.</p>
        )}
        <p className="text-[10px] text-muted-foreground">{data.note}</p>
      </CardContent>
    </Card>
  );
}
