"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowLeft, Clock, Download, FileText, Plus, Send } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { IncidentDetail, Report } from "@/lib/types";
import { formatDateTime, humanise, relativeTime } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Disclaimer, ErrorState, LoadingPanel, PageHeader, SeverityBadge, StatCard, StatusBadge } from "@/components/ui/states";

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [reportStage, setReportStage] = React.useState("early_warning");
  const [reportOpen, setReportOpen] = React.useState(false);
  const [timelineOpen, setTimelineOpen] = React.useState(false);
  const [timeline, setTimeline] = React.useState({ title: "", description: "", event_type: "note" });
  const [submitFor, setSubmitFor] = React.useState<Report | null>(null);
  const [submission, setSubmission] = React.useState({ submission_reference: "", submission_channel: "manual upload" });
  const [corrective, setCorrective] = React.useState("");

  const incident = useQuery({
    queryKey: ["incident", params.id],
    queryFn: () => api.get<IncidentDetail>(`/api/v1/incidents/${params.id}`),
  });

  const createReport = useMutation({
    mutationFn: () => api.post<Report>(`/api/v1/incidents/${params.id}/reports`, { report_type: reportStage }),
    onSuccess: async () => {
      toast.success("Report draft generated from incident data");
      setReportOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["incident", params.id] });
      await queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const transition = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.post(`/api/v1/reports/${id}/transition`, { status }),
    onSuccess: async () => {
      toast.success("Report status updated");
      await queryClient.invalidateQueries({ queryKey: ["incident", params.id] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const submit = useMutation({
    mutationFn: (report: Report) =>
      api.post(`/api/v1/reports/${report.id}/submit`, {
        submission_reference: submission.submission_reference,
        submission_channel: submission.submission_channel,
      }),
    onSuccess: async () => {
      toast.success("Submission recorded");
      setSubmitFor(null);
      await queryClient.invalidateQueries({ queryKey: ["incident", params.id] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const addTimeline = useMutation({
    mutationFn: () =>
      api.post(`/api/v1/incidents/${params.id}/timeline`, {
        ...timeline,
        occurred_at: new Date().toISOString(),
      }),
    onSuccess: async () => {
      toast.success("Timeline entry added");
      setTimelineOpen(false);
      setTimeline({ title: "", description: "", event_type: "note" });
      await queryClient.invalidateQueries({ queryKey: ["incident", params.id] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const updateIncident = useMutation({
    mutationFn: () =>
      api.patch(`/api/v1/incidents/${params.id}`, {
        corrective_measure_available_at: corrective ? new Date(corrective).toISOString() : undefined,
      }),
    onSuccess: async () => {
      toast.success("Corrective measure recorded; final-report clock recalculated");
      await queryClient.invalidateQueries({ queryKey: ["incident", params.id] });
    },
    onError: (error) => toast.error(errorMessage(error)),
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

  if (incident.isLoading) return <LoadingPanel rows={6} />;
  if (incident.isError || !incident.data) {
    return <ErrorState message={errorMessage(incident.error)} onRetry={() => incident.refetch()} />;
  }
  const data = incident.data;

  return (
    <div>
      <Link href="/incidents" className="mb-3 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> All incidents
      </Link>

      <PageHeader
        eyebrow={`${data.reference} · ${humanise(data.incident_type)}`}
        title={data.title}
        description={data.description}
        actions={
          <>
            <SeverityBadge severity={data.severity} />
            <StatusBadge status={data.status} />
            {can("incident:write") ? (
              <Button variant="outline" onClick={() => setTimelineOpen(true)}>
                <Plus className="h-4 w-4" /> Timeline entry
              </Button>
            ) : null}
          </>
        }
      />

      {data.actively_exploited ? (
        <Alert tone="danger" title="Active exploitation reported">
          Article 14 early warning is due within 24 hours of awareness and the vulnerability notification within
          72 hours. The two clocks are independent.
        </Alert>
      ) : null}

      <div className="mt-4 grid gap-3 lg:grid-cols-3">
        {data.deadlines.map((deadline) => (
          <Card key={deadline.stage}>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>{deadline.label}</CardTitle>
              <StatusBadge status={deadline.state} />
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <p className="flex items-center gap-1.5 text-muted-foreground">
                <Clock className="h-3.5 w-3.5" />
                {deadline.due_at ? `${formatDateTime(deadline.due_at)} · ${relativeTime(deadline.due_at)}` : "Clock not started"}
              </p>
              <p className="text-muted-foreground">{deadline.basis}</p>
              <p className="text-[11px] text-muted-foreground">{deadline.description}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Reports</CardTitle>
            {can("incident:write") ? (
              <Button size="sm" onClick={() => setReportOpen(true)}>
                <FileText className="h-3.5 w-3.5" /> Generate draft
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Stage</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Due</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.reports.length > 0 ? (
                  data.reports.map((report) => (
                    <TableRow key={report.id}>
                      <TableCell className="text-xs font-medium">{humanise(report.report_type)}</TableCell>
                      <TableCell className="font-mono text-xs">v{report.version}</TableCell>
                      <TableCell>
                        <StatusBadge status={report.status} />
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(report.due_at)}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap justify-end gap-1">
                          {can("incident:write") && report.status === "draft" ? (
                            <Button size="sm" variant="outline" onClick={() => transition.mutate({ id: report.id, status: "in_review" })}>
                              Submit for review
                            </Button>
                          ) : null}
                          {can("report:approve") && report.status === "in_review" ? (
                            <Button size="sm" onClick={() => transition.mutate({ id: report.id, status: "approved" })}>
                              Approve
                            </Button>
                          ) : null}
                          {can("incident:write") && report.status === "approved" ? (
                            <Button size="sm" onClick={() => { setSubmitFor(report); setSubmission({ submission_reference: "", submission_channel: "manual upload" }); }}>
                              <Send className="h-3.5 w-3.5" /> Record submission
                            </Button>
                          ) : null}
                          <Button size="sm" variant="ghost" onClick={() => exportReport(report, "pdf")} aria-label="Export PDF">
                            <Download className="h-3.5 w-3.5" /> PDF
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => exportReport(report, "json")} aria-label="Export JSON">
                            JSON
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableEmpty colSpan={5} message="No report drafts generated yet." />
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Incident facts</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <dl className="space-y-1.5">
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Aware at</dt>
                <dd>{formatDateTime(data.awareness_at)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Detected</dt>
                <dd>{formatDateTime(data.detected_at)}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Reportable</dt>
                <dd>{data.reportable ? "Yes" : "No"}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-muted-foreground">Corrective measure</dt>
                <dd>{formatDateTime(data.corrective_measure_available_at)}</dd>
              </div>
            </dl>
            {data.reportability_rationale ? (
              <p className="rounded-md border px-2.5 py-2 text-[11px] text-muted-foreground">{data.reportability_rationale}</p>
            ) : null}
            {data.corrective_measures ? (
              <div>
                <p className="mb-1 text-[11px] uppercase tracking-wider text-muted-foreground">Corrective measures</p>
                <p className="text-[11px] text-muted-foreground">{data.corrective_measures}</p>
              </div>
            ) : null}
            {can("incident:write") ? (
              <div className="space-y-2 border-t pt-3">
                <Field label="Corrective measure available at" htmlFor="corrective">
                  <Input id="corrective" type="datetime-local" value={corrective} onChange={(event) => setCorrective(event.target.value)} />
                </Field>
                <Button size="sm" variant="outline" onClick={() => updateIncident.mutate()} loading={updateIncident.isPending} disabled={!corrective}>
                  Update final-report clock
                </Button>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4">
        <Card>
          <CardHeader>
            <CardTitle>Timeline</CardTitle>
            <p className="text-xs text-muted-foreground">Chronological record used when drafting the reports.</p>
          </CardHeader>
          <CardContent>
            {data.timeline.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">No timeline entries.</p>
            ) : (
              <ol className="relative space-y-4 border-l pl-5">
                {data.timeline.map((entry) => (
                  <li key={entry.id} className="relative">
                    <span className="absolute -left-[25px] mt-1.5 h-2 w-2 rounded-full bg-primary" />
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-xs font-medium">{entry.title}</p>
                      <Badge tone="outline" className="text-[10px]">{humanise(entry.event_type)}</Badge>
                      <span className="text-[11px] text-muted-foreground">{formatDateTime(entry.occurred_at)}</span>
                    </div>
                    {entry.description ? <p className="mt-0.5 text-[11px] text-muted-foreground">{entry.description}</p> : null}
                  </li>
                ))}
              </ol>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4">
        <Disclaimer>
          Deadlines follow the periods stated in Article 14 of Regulation (EU) 2024/2847 as published on EUR-Lex.
          Verify the current text and any implementing guidance before relying on a calculated date.
        </Disclaimer>
      </div>

      <Dialog
        open={reportOpen}
        onClose={() => setReportOpen(false)}
        title="Generate report draft"
        description="The draft is populated from incident data, products and linked vulnerabilities."
        size="sm"
        footer={
          <>
            <Button variant="outline" onClick={() => setReportOpen(false)}>Cancel</Button>
            <Button onClick={() => createReport.mutate()} loading={createReport.isPending}>Generate</Button>
          </>
        }
      >
        <Field label="Report stage" htmlFor="report-stage">
          <Select id="report-stage" value={reportStage} onChange={(event) => setReportStage(event.target.value)}>
            <option value="early_warning">Early warning (24 h)</option>
            <option value="vulnerability_notification">Vulnerability notification (72 h)</option>
            <option value="final_report">Final report</option>
          </Select>
        </Field>
      </Dialog>

      <Dialog
        open={timelineOpen}
        onClose={() => setTimelineOpen(false)}
        title="Add timeline entry"
        size="sm"
        footer={
          <>
            <Button variant="outline" onClick={() => setTimelineOpen(false)}>Cancel</Button>
            <Button onClick={() => addTimeline.mutate()} loading={addTimeline.isPending} disabled={timeline.title.length < 3}>
              Add entry
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Title" htmlFor="tl-title">
            <Input id="tl-title" value={timeline.title} onChange={(event) => setTimeline({ ...timeline, title: event.target.value })} />
          </Field>
          <Field label="Event type" htmlFor="tl-type">
            <Input id="tl-type" value={timeline.event_type} onChange={(event) => setTimeline({ ...timeline, event_type: event.target.value })} />
          </Field>
          <Field label="Description" htmlFor="tl-description">
            <Textarea id="tl-description" rows={3} value={timeline.description} onChange={(event) => setTimeline({ ...timeline, description: event.target.value })} />
          </Field>
        </div>
      </Dialog>

      <Dialog
        open={Boolean(submitFor)}
        onClose={() => setSubmitFor(null)}
        title="Record submission"
        description="Record what was submitted and where. CRA Compass does not transmit reports itself."
        size="sm"
        footer={
          <>
            <Button variant="outline" onClick={() => setSubmitFor(null)}>Cancel</Button>
            <Button
              onClick={() => submitFor && submit.mutate(submitFor)}
              loading={submit.isPending}
              disabled={!submission.submission_reference}
            >
              Record submission
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Submission reference" htmlFor="sub-ref">
            <Input id="sub-ref" value={submission.submission_reference} onChange={(event) => setSubmission({ ...submission, submission_reference: event.target.value })} />
          </Field>
          <Field label="Channel" htmlFor="sub-channel">
            <Input id="sub-channel" value={submission.submission_channel} onChange={(event) => setSubmission({ ...submission, submission_channel: event.target.value })} />
          </Field>
        </div>
      </Dialog>
    </div>
  );
}
