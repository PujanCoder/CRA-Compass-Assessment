"use client";

import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { Download, FileText } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import type { Page, Report } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Button, Select } from "@/components/ui/primitives";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { Disclaimer, EmptyState, ErrorState, PageHeader, Pagination, StatusBadge } from "@/components/ui/states";

export default function ReportsPage() {
  const [page, setPage] = React.useState(1);
  const [typeFilter, setTypeFilter] = React.useState("");

  const reports = useQuery({
    queryKey: ["reports", page, typeFilter],
    queryFn: () =>
      api.get<Page<Report>>("/api/v1/reports", {
        page,
        page_size: 25,
        report_type: typeFilter || undefined,
      }),
  });

  const exportReport = async (report: Report, format: "pdf" | "json") => {
    try {
      const blob = await api.post<Blob>(`/api/v1/reports/${report.id}/export`, undefined, { format });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${report.report_type}-${report.id.slice(0, 8)}.${format}`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      toast.error(errorMessage(error));
    }
  };

  return (
    <div>
      <PageHeader
        eyebrow="Article 14"
        title="Reporting centre"
        description="Every generated report, its version history and its submission record."
        actions={
          <Select className="w-64" value={typeFilter} onChange={(event) => { setTypeFilter(event.target.value); setPage(1); }} aria-label="Filter by report type">
            <option value="">All stages</option>
            <option value="early_warning">Early warning</option>
            <option value="vulnerability_notification">Vulnerability notification</option>
            <option value="final_report">Final report</option>
          </Select>
        }
      />

      <Alert tone="warning" title="Drafts only">
        CRA Compass generates drafts. Review each report, confirm the facts, and submit it through the official
        channel yourself. Submission records here are your own record of what was sent.
      </Alert>

      {reports.isError ? (
        <ErrorState message={errorMessage(reports.error)} onRetry={() => reports.refetch()} />
      ) : (
        <div className="mt-4 card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Report</TableHead>
                <TableHead>Incident</TableHead>
                <TableHead>Stage</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Due</TableHead>
                <TableHead>Submitted</TableHead>
                <TableHead className="text-right">Export</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {reports.isLoading ? (
                <TableSkeleton rows={6} columns={8} />
              ) : reports.data && reports.data.items.length > 0 ? (
                reports.data.items.map((report) => (
                  <TableRow key={report.id}>
                    <TableCell>
                      <Link href={`/incidents/${report.incident_id}`} className="inline-flex items-center gap-1 text-xs font-medium hover:underline">
                        <FileText className="h-3.5 w-3.5" /> {report.id.slice(0, 8)}
                      </Link>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{report.incident_id.slice(0, 8)}</TableCell>
                    <TableCell className="text-xs">{humanise(report.report_type)}</TableCell>
                    <TableCell className="font-mono text-xs">v{report.version}</TableCell>
                    <TableCell>
                      <StatusBadge status={report.status} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(report.due_at)}</TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {report.submitted_at ? `${formatDateTime(report.submitted_at)} · ${report.submission_reference}` : "—"}
                    </TableCell>
                    <TableCell>
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="ghost" onClick={() => exportReport(report, "pdf")}>
                          <Download className="h-3.5 w-3.5" /> PDF
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => exportReport(report, "json")}>
                          JSON
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={8} message="No reports generated yet." />
              )}
            </TableBody>
          </Table>
          {reports.data ? (
            <Pagination page={reports.data.page} pages={reports.data.pages} total={reports.data.total} pageSize={reports.data.page_size} onPage={setPage} />
          ) : null}
        </div>
      )}

      {!reports.isLoading && reports.data?.total === 0 ? (
        <div className="mt-4">
          <EmptyState
            title="No reports"
            description="Generate a draft from an incident to start the reporting workflow."
            action={
              <Link href="/incidents">
                <Button>Open incidents</Button>
              </Link>
            }
          />
        </div>
      ) : null}

      <div className="mt-4">
        <Disclaimer>
          Exports contain a disclaimer and the calculated deadline basis. They are not submissions and carry no
          legal effect.
        </Disclaimer>
      </div>
    </div>
  );
}
