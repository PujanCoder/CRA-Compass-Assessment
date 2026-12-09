"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, FileSearch, ShieldQuestion, XCircle } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { CraCategory, CraProfile, CraProfileFacts, CraProfilePage } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Checkbox,
  Field,
  Select,
  Textarea,
} from "@/components/ui/primitives";
import { Disclaimer, EmptyState, ErrorState, KeyValue, LoadingPanel, StatusBadge } from "@/components/ui/states";

const EMPTY_FACTS: CraProfileFacts = {
  economic_operator_role: "manufacturer",
  product_nature: "software",
  has_data_connection: true,
  placed_on_eu_market: true,
  commercial_activity: true,
  remote_data_processing: false,
  foss_not_monetised: false,
  excluded_mdr: false,
  excluded_ivdr: false,
  excluded_vehicles: false,
  excluded_aviation: false,
  excluded_marine: false,
  excluded_spare_parts: false,
  excluded_national_security: false,
  category_id: null,
  harmonised_standards_applied: null,
  foss_documentation_public: false,
  notes: null,
};

const EXCLUSIONS: { key: keyof CraProfileFacts; label: string }[] = [
  { key: "excluded_mdr", label: "Medical device (Regulation (EU) 2017/745)" },
  { key: "excluded_ivdr", label: "In vitro diagnostic medical device (Regulation (EU) 2017/746)" },
  { key: "excluded_vehicles", label: "Vehicle type-approval (Regulation (EU) 2019/2144)" },
  { key: "excluded_aviation", label: "Certified under Regulation (EU) 2018/1139" },
  { key: "excluded_marine", label: "Marine equipment (Directive 2014/90/EU)" },
  { key: "excluded_spare_parts", label: "Spare part replacing an identical component" },
  {
    key: "excluded_national_security",
    label: "Exclusively national security, defence or classified information",
  },
];

const FLAGS: { key: keyof CraProfileFacts; label: string; hint?: string }[] = [
  { key: "has_data_connection", label: "Has a logical or physical data connection", hint: "Article 2(1)" },
  { key: "remote_data_processing", label: "Relies on remote data processing", hint: "Article 3(2)" },
  { key: "placed_on_eu_market", label: "Placed on the EU market" },
  { key: "commercial_activity", label: "Supplied in the course of a commercial activity" },
  { key: "foss_not_monetised", label: "Free and open-source and not monetised" },
  {
    key: "foss_documentation_public",
    label: "Technical documentation published at placing on the market",
    hint: "Article 32(5)",
  },
];

const LABELS: Record<string, string> = {
  in_scope: "In scope",
  out_of_scope: "Out of scope",
  needs_review: "Needs review",
  default: "Default (no annex category)",
  important_class_i: "Important class I (Annex III)",
  important_class_ii: "Important class II (Annex III)",
  critical: "Critical (Annex IV)",
  internal_control: "Internal control (Annex VIII)",
  eu_type_examination: "EU type-examination (Annex VIII)",
  full_quality_assurance: "Full quality assurance (Annex VIII)",
  certification_scheme: "European certification scheme",
  not_applicable: "Not applicable",
  undetermined: "Undetermined",
};

const label = (value: string) => LABELS[value] ?? humanise(value);

const APPLICABILITY_TONE: Record<CraProfile["applicability"], "success" | "warning" | "danger"> = {
  in_scope: "warning",
  out_of_scope: "success",
  needs_review: "danger",
};

function factsFromProfile(profile: CraProfile): CraProfileFacts {
  return {
    economic_operator_role: profile.economic_operator_role,
    product_nature: profile.product_nature,
    has_data_connection: profile.has_data_connection,
    placed_on_eu_market: profile.placed_on_eu_market,
    commercial_activity: profile.commercial_activity,
    remote_data_processing: profile.remote_data_processing,
    foss_not_monetised: profile.foss_not_monetised,
    excluded_mdr: profile.excluded_mdr,
    excluded_ivdr: profile.excluded_ivdr,
    excluded_vehicles: profile.excluded_vehicles,
    excluded_aviation: profile.excluded_aviation,
    excluded_marine: profile.excluded_marine,
    excluded_spare_parts: profile.excluded_spare_parts,
    excluded_national_security: profile.excluded_national_security,
    category_id: profile.category_id,
    harmonised_standards_applied: profile.harmonised_standards_applied,
    foss_documentation_public: profile.foss_documentation_public,
    notes: null,
  };
}

export function CraProfilePanel({ productId }: { productId: string }) {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [facts, setFacts] = React.useState<CraProfileFacts>(EMPTY_FACTS);
  const [editing, setEditing] = React.useState(false);
  const [reviewNotes, setReviewNotes] = React.useState("");

  const profile = useQuery({
    queryKey: ["product", productId, "cra-profile"],
    queryFn: () => api.get<CraProfilePage>(`/api/v1/products/${productId}/cra-profile`),
  });

  const categories = useQuery({
    queryKey: ["cra", "categories"],
    queryFn: () => api.get<CraCategory[]>("/api/v1/cra/categories"),
  });

  const current = profile.data?.current ?? null;

  const save = useMutation({
    mutationFn: (payload: CraProfileFacts) =>
      api.post<CraProfile>(`/api/v1/products/${productId}/cra-profile`, payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "cra-profile"] });
      setEditing(false);
      toast.success("Screening recorded");
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const review = useMutation({
    mutationFn: (decision: "approved" | "rejected" | "changes_requested") =>
      api.post<CraProfile>(`/api/v1/products/${productId}/cra-profile/review`, {
        decision,
        notes: reviewNotes || null,
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["product", productId, "cra-profile"] });
      setReviewNotes("");
      toast.success("Review recorded");
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const setFlag = <K extends keyof CraProfileFacts>(key: K, value: CraProfileFacts[K]) =>
    setFacts((prev) => ({ ...prev, [key]: value }));

  if (profile.isLoading) return <LoadingPanel rows={5} />;
  if (profile.error) {
    return <ErrorState message={errorMessage(profile.error)} onRetry={() => profile.refetch()} />;
  }

  const showForm = editing || !current;

  return (
    <div className="space-y-4">
      <Disclaimer>{profile.data?.disclaimer}</Disclaimer>

      {showForm ? (
        <Card>
          <CardHeader>
            <CardTitle>{current ? "Re-assess this product" : "Screen this product against the CRA"}</CardTitle>
            <p className="text-xs text-muted-foreground">
              Every answer is recorded as a new version. Nothing is inferred: declare the facts, then a reviewer
              confirms the reading.
            </p>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Your role for this product">
                <Select
                  value={facts.economic_operator_role}
                  onChange={(event) => setFlag("economic_operator_role", event.target.value)}
                >
                  <option value="manufacturer">Manufacturer</option>
                  <option value="importer">Importer</option>
                  <option value="distributor">Distributor</option>
                  <option value="oss_steward">Open-source software steward</option>
                </Select>
              </Field>
              <Field label="Product nature">
                <Select
                  value={facts.product_nature}
                  onChange={(event) => setFlag("product_nature", event.target.value)}
                >
                  <option value="software">Software</option>
                  <option value="hardware">Hardware</option>
                  <option value="combined">Software and hardware</option>
                </Select>
              </Field>
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              {FLAGS.map((flag) => (
                <label key={String(flag.key)} className="flex items-start gap-2 text-sm">
                  <Checkbox
                    checked={Boolean(facts[flag.key])}
                    onChange={(event) => setFlag(flag.key, event.target.checked)}
                  />
                  <span>
                    {flag.label}
                    {flag.hint ? (
                      <span className="ml-1 text-[11px] text-muted-foreground">({flag.hint})</span>
                    ) : null}
                  </span>
                </label>
              ))}
            </div>

            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                Scope exclusions
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                {EXCLUSIONS.map((exclusion) => (
                  <label key={String(exclusion.key)} className="flex items-start gap-2 text-sm">
                    <Checkbox
                      checked={Boolean(facts[exclusion.key])}
                      onChange={(event) => setFlag(exclusion.key, event.target.checked)}
                    />
                    <span>{exclusion.label}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field
                label="Annex III or Annex IV category"
                hint="Leave empty if no category describes the core functionality."
              >
                <Select
                  value={facts.category_id ?? ""}
                  onChange={(event) => setFlag("category_id", event.target.value || null)}
                >
                  <option value="">No annex category</option>
                  {(categories.data ?? []).map((category) => (
                    <option key={category.id} value={category.id}>
                      Annex {category.annex}
                      {category.annex_class ? ` (class ${category.annex_class})` : ""} — {category.item_number}.{" "}
                      {category.name.length > 90 ? `${category.name.slice(0, 90)}…` : category.name}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field
                label="Harmonised standards applied?"
                hint="Article 32(2): an unknown position is treated as 'not applied' until confirmed."
              >
                <Select
                  value={
                    facts.harmonised_standards_applied === null
                      ? ""
                      : facts.harmonised_standards_applied
                        ? "yes"
                        : "no"
                  }
                  onChange={(event) =>
                    setFlag(
                      "harmonised_standards_applied",
                      event.target.value === "" ? null : event.target.value === "yes",
                    )
                  }
                >
                  <option value="">Unknown</option>
                  <option value="yes">Yes, applied in full</option>
                  <option value="no">No, or only in part</option>
                </Select>
              </Field>
            </div>

            <Field label="Analyst notes">
              <Textarea
                value={facts.notes ?? ""}
                onChange={(event) => setFacts((prev) => ({ ...prev, notes: event.target.value }))}
                placeholder="Why this reading is correct, references to internal documents…"
              />
            </Field>

            <div className="flex flex-wrap gap-2">
              <Button
                onClick={() => save.mutate(facts)}
                disabled={save.isPending || !can("compliance:write")}
              >
                {save.isPending ? "Recording…" : "Record screening"}
              </Button>
              {current ? (
                <Button
                  variant="ghost"
                  onClick={() => {
                    setEditing(false);
                    setFacts(current ? factsFromProfile(current) : EMPTY_FACTS);
                  }}
                >
                  Cancel
                </Button>
              ) : null}
            </div>
            {!can("compliance:write") ? (
              <p className="text-xs text-muted-foreground">
                Your role can read the screening but not record one. Ask a compliance officer or administrator.
              </p>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {current && !editing ? (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center gap-2">
                  <FileSearch className="h-4 w-4" /> Preliminary reading
                  <Badge tone={APPLICABILITY_TONE[current.applicability]}>
                    {label(current.applicability)}
                  </Badge>
                  <StatusBadge status={current.review_status} />
                </CardTitle>
                <p className="text-xs text-muted-foreground">
                  Version {current.version} · recorded {formatDateTime(current.created_at)} · confidence{" "}
                  {current.confidence}
                </p>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-x-8 sm:grid-cols-2">
                  <KeyValue label="Classification">{label(current.classification)}</KeyValue>
                  <KeyValue label="Conformity route">{label(current.conformity_route)}</KeyValue>
                  <KeyValue label="Operator role">{humanise(current.economic_operator_role)}</KeyValue>
                  <KeyValue label="Annex category">
                    {current.category ? current.category.name : "None declared"}
                  </KeyValue>
                  <KeyValue label="Source">{current.source_document_version}</KeyValue>
                  <KeyValue label="Reviewed">
                    {current.reviewed_at ? formatDateTime(current.reviewed_at) : "Not yet reviewed"}
                  </KeyValue>
                </dl>
                <a
                  className="mt-3 inline-block text-xs text-primary underline-offset-4 hover:underline"
                  href={current.source_url}
                  target="_blank"
                  rel="noreferrer"
                >
                  Read the Regulation on EUR-Lex
                </a>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldQuestion className="h-4 w-4" /> Review
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="text-xs text-muted-foreground">
                  The screening is a preliminary reading. A named person with the report:approve permission must
                  confirm it before it is relied on.
                </p>
                <Textarea
                  value={reviewNotes}
                  onChange={(event) => setReviewNotes(event.target.value)}
                  placeholder="Review notes"
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    onClick={() => review.mutate("approved")}
                    disabled={review.isPending || !can("report:approve")}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" /> Approve
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => review.mutate("changes_requested")}
                    disabled={review.isPending || !can("report:approve")}
                  >
                    <CircleAlert className="h-3.5 w-3.5" /> Request changes
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => review.mutate("rejected")}
                    disabled={review.isPending || !can("report:approve")}
                  >
                    <XCircle className="h-3.5 w-3.5" /> Reject
                  </Button>
                </div>
                {current.reviewer_notes ? (
                  <p className="text-xs text-muted-foreground">Last note: {current.reviewer_notes}</p>
                ) : null}
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setFacts(factsFromProfile(current));
                    setEditing(true);
                  }}
                  disabled={!can("compliance:write")}
                >
                  Re-assess
                </Button>
              </CardContent>
            </Card>
          </div>

          {(current.open_questions.length > 0 || current.missing_information.length > 0) && (
            <Alert tone="warning" title="Before relying on this reading">
              <ul className="list-disc space-y-1 pl-4">
                {current.missing_information.map((item) => (
                  <li key={item}>{item}</li>
                ))}
                {current.open_questions.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </Alert>
          )}

          <Card>
            <CardHeader>
              <CardTitle>Why the engine reached this reading</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {current.reasoning.map((item) => (
                <div key={`${item.rule}-${item.citation}`} className="rounded-md border border-border/60 p-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge tone="outline">{item.rule}</Badge>
                    <span className="font-mono text-[11px] text-muted-foreground">{item.citation}</span>
                    <Badge tone={item.outcome.includes("out_of_scope") ? "success" : "default"}>
                      {label(item.outcome)}
                    </Badge>
                  </div>
                  <p className="mt-1 text-sm">{item.detail}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Version history</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {(profile.data?.history ?? []).map((row) => (
                <div
                  key={row.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/60 px-3 py-2 text-xs"
                >
                  <span className="font-medium">v{row.version}</span>
                  <span>{label(row.applicability)}</span>
                  <span>{label(row.classification)}</span>
                  <StatusBadge status={row.review_status} />
                  <span className="text-muted-foreground">{formatDateTime(row.created_at)}</span>
                </div>
              ))}
            </CardContent>
          </Card>
        </>
      ) : null}

      {!current && !showForm ? (
        <EmptyState
          title="No screening yet"
          description="Record the product facts to produce a preliminary reading."
        />
      ) : null}
    </div>
  );
}
