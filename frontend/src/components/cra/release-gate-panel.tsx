"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleSlash, MinusCircle, Rocket, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { ReleaseAssessment, ReleaseCheck, ReleasePolicy } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { EmptyState, ErrorState, LoadingPanel, StatusBadge } from "@/components/ui/states";

const CHECK_ICON: Record<ReleaseCheck["status"], React.ReactNode> = {
  pass: <CheckCircle2 className="h-4 w-4 text-emerald-500" />,
  warn: <ShieldAlert className="h-4 w-4 text-amber-500" />,
  fail: <CircleSlash className="h-4 w-4 text-rose-500" />,
  not_applicable: <MinusCircle className="h-4 w-4 text-muted-foreground" />,
};

const STATUS_TONE: Record<ReleaseAssessment["status"], "success" | "warning" | "danger" | "default"> = {
  approved: "success",
  ready: "success",
  ready_with_accepted_risks: "warning",
  blocked: "danger",
  pending_assessment: "default",
};

export function ReleaseGatePanel({ productId, defaultVersion }: { productId: string; defaultVersion?: string }) {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [version, setVersion] = React.useState(defaultVersion ?? "1.0.0");
  const [policyId, setPolicyId] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [riskReason, setRiskReason] = React.useState("");

  const policies = useQuery({
    queryKey: ["release-policies"],
    queryFn: () => api.get<ReleasePolicy[]>("/api/v1/release-policies"),
  });

  const assessments = useQuery({
    queryKey: ["product", productId, "release-assessments"],
    queryFn: () => api.get<ReleaseAssessment[]>(`/api/v1/products/${productId}/release-assessments`),
  });

  const evaluate = useMutation({
    mutationFn: () =>
      api.post<ReleaseAssessment>(`/api/v1/products/${productId}/release-assessments`, {
        product_version: version,
        policy_id: policyId || null,
        accepted_risks: riskReason ? [{ reason: riskReason }] : [],
      }),
    onSuccess: async (result) => {
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "release-assessments"] });
      toast[result.status === "blocked" ? "error" : "success"](result.summary);
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const approve = useMutation({
    mutationFn: (assessmentId: string) =>
      api.post<ReleaseAssessment>(`/api/v1/release-assessments/${assessmentId}/approve`, {
        notes: notes || null,
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "release-assessments"] });
      setNotes("");
      toast.success("Release approved and recorded in the audit trail");
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  if (assessments.isLoading || policies.isLoading) return <LoadingPanel rows={4} />;
  if (assessments.error) {
    return <ErrorState message={errorMessage(assessments.error)} onRetry={() => assessments.refetch()} />;
  }

  const rows = assessments.data ?? [];

  return (
    <div className="space-y-4">
      <Alert tone="info" title="An engineering control, not a legal certificate">
        The gate applies the policy your organisation configured. A blocked release is not a legal finding, and an
        approved release is not a declaration of conformity under Regulation (EU) 2024/2847.
      </Alert>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Rocket className="h-4 w-4" /> Evaluate a release
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Product version">
              <Input value={version} onChange={(event) => setVersion(event.target.value)} />
            </Field>
            <Field label="Policy">
              <Select value={policyId} onChange={(event) => setPolicyId(event.target.value)}>
                <option value="">Default policy</option>
                {(policies.data ?? []).map((policy) => (
                  <option key={policy.id} value={policy.id}>
                    {policy.name}
                    {policy.is_default ? " (default)" : ""}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <Field
            label="Accepted risk (optional)"
            hint="Recorded only when the gate returns warnings rather than failures."
          >
            <Input
              value={riskReason}
              onChange={(event) => setRiskReason(event.target.value)}
              placeholder="e.g. Compensating network control documented in SEC-42"
            />
          </Field>
          <Button
            onClick={() => evaluate.mutate()}
            disabled={evaluate.isPending || !version.trim() || !can("compliance:write")}
          >
            {evaluate.isPending ? "Evaluating…" : "Run gate"}
          </Button>
        </CardContent>
      </Card>

      {rows.length === 0 ? (
        <EmptyState
          title="No release has been assessed"
          description="Run the gate to record the first decision for this product."
        />
      ) : (
        rows.map((assessment) => (
          <Card key={assessment.id}>
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2">
                Version {assessment.product_version}
                <Badge tone={STATUS_TONE[assessment.status]}>{humanise(assessment.status)}</Badge>
                <span className="text-xs font-normal text-muted-foreground">
                  {formatDateTime(assessment.created_at)}
                </span>
              </CardTitle>
              <p className="text-sm">{assessment.summary}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <ul className="space-y-2">
                {assessment.checks.map((check) => (
                  <li key={check.key} className="flex items-start gap-2 text-sm">
                    <span className="mt-0.5">{CHECK_ICON[check.status]}</span>
                    <span>
                      <span className="font-medium">{check.label}</span>
                      <span className="ml-2 text-xs text-muted-foreground">{humanise(check.status)}</span>
                      <span className="block text-xs text-muted-foreground">{check.detail}</span>
                      {check.citation ? (
                        <span className="block text-[11px] font-mono text-muted-foreground/80">{check.citation}</span>
                      ) : null}
                    </span>
                  </li>
                ))}
              </ul>

              {assessment.status === "approved" ? (
                <p className="text-xs text-muted-foreground">
                  Approved {formatDateTime(assessment.approved_at)}
                  {assessment.approval_notes ? ` — ${assessment.approval_notes}` : ""}
                </p>
              ) : assessment.status === "blocked" ? (
                <p className="text-xs text-muted-foreground">
                  A blocked assessment cannot be approved. Fix the failing checks and run the gate again.
                </p>
              ) : (
                <div className="space-y-2">
                  <Textarea
                    value={notes}
                    onChange={(event) => setNotes(event.target.value)}
                    placeholder="Approval note (recorded in the audit trail)"
                  />
                  <Button
                    size="sm"
                    onClick={() => approve.mutate(assessment.id)}
                    disabled={approve.isPending || !can("report:approve")}
                  >
                    Approve release
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        ))
      )}
    </div>
  );
}
