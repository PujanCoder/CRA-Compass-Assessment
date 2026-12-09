"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CheckCircle2, Plus, Sparkles, XCircle } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { AuditLog, IntegrationEntry, Membership, Organisation, Page, ToolStatus } from "@/lib/types";
import { formatDateTime, humanise } from "@/lib/utils";
import { Alert, Badge, Button, Card, CardContent, CardHeader, CardTitle, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { SystemHealth } from "@/components/intelligence/system-health";
import { ErrorState, PageHeader, Pagination, StatusBadge, Tabs } from "@/components/ui/states";

type TabValue = "organisation" | "members" | "integrations" | "system" | "audit" | "demo";

const ROLES = ["org_admin", "security_analyst", "compliance_officer", "viewer"];

export default function SettingsPage() {
  const { me, organisation, can, logout } = useAuth();
  const queryClient = useQueryClient();
  const [tab, setTab] = React.useState<TabValue>("organisation");
  const [orgName, setOrgName] = React.useState("");
  const [orgDescription, setOrgDescription] = React.useState("");
  const [inviteOpen, setInviteOpen] = React.useState(false);
  const [invite, setInvite] = React.useState({ email: "", role: "viewer" });
  const [inviteToken, setInviteToken] = React.useState<string | null>(null);
  const [auditPage, setAuditPage] = React.useState(1);

  React.useEffect(() => {
    if (organisation) {
      setOrgName(organisation.name);
      setOrgDescription(organisation.description ?? "");
    }
  }, [organisation]);

  const members = useQuery({
    queryKey: ["members"],
    queryFn: () => api.get<Membership[]>("/api/v1/organisations/members"),
    enabled: tab === "members",
  });

  const integrations = useQuery({
    queryKey: ["integrations"],
    queryFn: () =>
      api.get<{
        integrations: IntegrationEntry[];
        runtime: { offline_mode: boolean; email_enabled: boolean; ollama_enabled: boolean; redis_configured: boolean };
      }>("/api/v1/integrations"),
    enabled: tab === "integrations",
  });

  const tools = useQuery({
    queryKey: ["sbom-tools"],
    queryFn: () => api.get<ToolStatus[]>("/api/v1/sboms/tools"),
    enabled: tab === "demo",
  });

  const audit = useQuery({
    queryKey: ["audit", auditPage],
    queryFn: () => api.get<Page<AuditLog>>("/api/v1/audit-logs", { page: auditPage, page_size: 25 }),
    enabled: tab === "audit",
  });

  const demoStatus = useQuery({
    queryKey: ["demo-status"],
    queryFn: () => api.get<{ demo_products: { id: string; name: string }[]; note: string }>("/api/v1/demo/status"),
    enabled: tab === "demo",
  });

  const updateOrg = useMutation({
    mutationFn: () => api.patch<Organisation>("/api/v1/organisations", { name: orgName, description: orgDescription }),
    onSuccess: async () => {
      toast.success("Organisation updated");
      await queryClient.invalidateQueries({ queryKey: ["me"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const sendInvite = useMutation({
    mutationFn: () => api.post<{ invite_token: string }>("/api/v1/organisations/members/invite", invite),
    onSuccess: async (result) => {
      setInviteToken(result.invite_token);
      await queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const updateRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: string }) =>
      api.patch(`/api/v1/organisations/members/${id}`, { role }),
    onSuccess: async () => {
      toast.success("Role updated");
      await queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const removeMember = useMutation({
    mutationFn: (id: string) => api.del(`/api/v1/organisations/members/${id}`),
    onSuccess: async () => {
      toast.success("Member removed");
      await queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const toggleIntegration = useMutation({
    mutationFn: ({ kind, enabled }: { kind: string; enabled: boolean }) =>
      api.patch(`/api/v1/integrations/${kind}`, { enabled }),
    onSuccess: async () => {
      toast.success("Integration updated");
      await queryClient.invalidateQueries({ queryKey: ["integrations"] });
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const seedDemo = useMutation({
    mutationFn: () => api.post("/api/v1/demo/seed"),
    onSuccess: async () => {
      toast.success("Demo product and SBOM created");
      await queryClient.invalidateQueries();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Workspace"
        title="Settings"
        description="Organisation profile, membership, integrations, audit history and demo content."
      />

      <Tabs<TabValue>
        value={tab}
        onChange={setTab}
        options={[
          { value: "organisation", label: "Organisation" },
          { value: "members", label: "Members" },
          { value: "integrations", label: "Integrations" },
          { value: "system", label: "System health" },
          { value: "audit", label: "Audit history" },
          { value: "demo", label: "Demo & tools" },
        ]}
      />

      <div className="mt-4">
        {tab === "organisation" ? (
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Organisation profile</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <Field label="Name" htmlFor="org-name">
                  <Input id="org-name" value={orgName} onChange={(event) => setOrgName(event.target.value)} />
                </Field>
                <Field label="Description" htmlFor="org-description">
                  <Textarea id="org-description" rows={3} value={orgDescription} onChange={(event) => setOrgDescription(event.target.value)} />
                </Field>
                <Button onClick={() => updateOrg.mutate()} loading={updateOrg.isPending} disabled={!can("product:write")}>
                  Save changes
                </Button>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Session</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <p className="font-medium">{me?.user.full_name}</p>
                <p className="text-muted-foreground">{me?.user.email}</p>
                <Badge tone="outline">{humanise(me?.role ?? "viewer")}</Badge>
                <div className="pt-3">
                  <Button variant="outline" size="sm" onClick={logout}>
                    Sign out of this device
                  </Button>
                </div>
                <p className="pt-3 text-[11px] text-muted-foreground">
                  Sessions are cookie-based with a CSRF double-submit token. Revoke a session from another device
                  through the sessions API if needed.
                </p>
              </CardContent>
            </Card>
          </div>
        ) : null}

        {tab === "members" ? (
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <CardTitle>Members</CardTitle>
              {can("product:write") ? (
                <Button size="sm" onClick={() => { setInviteOpen(true); setInviteToken(null); }}>
                  <Plus className="h-3.5 w-3.5" /> Invite member
                </Button>
              ) : null}
            </CardHeader>
            <CardContent className="p-0">
              {members.isError ? (
                <ErrorState message={errorMessage(members.error)} onRetry={() => members.refetch()} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Member</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Joined</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {members.isLoading ? (
                      <TableSkeleton rows={4} columns={5} />
                    ) : members.data && members.data.length > 0 ? (
                      members.data.map((member) => (
                        <TableRow key={member.id}>
                          <TableCell className="text-xs">{member.invited_email ?? member.user_id?.slice(0, 8)}</TableCell>
                          <TableCell>
                            {can("product:write") && member.status === "active" ? (
                              <Select
                                className="h-8 w-44 text-xs"
                                value={member.role}
                                onChange={(event) => updateRole.mutate({ id: member.id, role: event.target.value })}
                                aria-label="Change role"
                              >
                                {ROLES.map((role) => (
                                  <option key={role} value={role}>
                                    {humanise(role)}
                                  </option>
                                ))}
                              </Select>
                            ) : (
                              <Badge tone="outline">{humanise(member.role)}</Badge>
                            )}
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={member.status} />
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">{formatDateTime(member.joined_at)}</TableCell>
                          <TableCell className="text-right">
                            {can("product:write") ? (
                              <Button size="sm" variant="ghost" onClick={() => removeMember.mutate(member.id)}>
                                Remove
                              </Button>
                            ) : null}
                          </TableCell>
                        </TableRow>
                      ))
                    ) : (
                      <TableEmpty colSpan={5} message="No members." />
                    )}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        ) : null}

        {tab === "integrations" ? (
          <div className="space-y-4">
            <Alert tone="info" title="No credentials are required">
              All vulnerability sources and SBOM tools are public or local. Email and local AI are optional and
              disabled by default.
            </Alert>
            {integrations.isError ? (
              <ErrorState message={errorMessage(integrations.error)} onRetry={() => integrations.refetch()} />
            ) : integrations.data ? (
              <>
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  {[
                    ["Offline mode", integrations.data.runtime.offline_mode],
                    ["Email enabled", integrations.data.runtime.email_enabled],
                    ["Local AI", integrations.data.runtime.ollama_enabled],
                    ["Redis configured", integrations.data.runtime.redis_configured],
                  ].map(([label, value]) => (
                    <div key={String(label)} className="card-surface flex items-center justify-between px-4 py-3">
                      <span className="text-xs text-muted-foreground">{label}</span>
                      {value ? <CheckCircle2 className="h-4 w-4 text-emerald-500" /> : <XCircle className="h-4 w-4 text-muted-foreground" />}
                    </div>
                  ))}
                </div>
                <div className="grid gap-3 lg:grid-cols-2">
                  {integrations.data.integrations.map((integration) => (
                    <Card key={integration.kind}>
                      <CardHeader className="flex-row items-start justify-between">
                        <div>
                          <CardTitle>{integration.name}</CardTitle>
                          <p className="text-[11px] uppercase tracking-wider text-muted-foreground">{integration.category.replace(/_/g, " ")}</p>
                        </div>
                        <Badge tone={integration.enabled ? "success" : "outline"}>{integration.enabled ? "Enabled" : "Disabled"}</Badge>
                      </CardHeader>
                      <CardContent className="space-y-2 text-xs">
                        <p className="text-muted-foreground">{integration.description}</p>
                        {integration.runtime_status ? (
                          <p className="text-[11px]">
                            Runtime: <span className={integration.runtime_status === "available" ? "text-emerald-500" : "text-amber-500"}>{integration.runtime_status}</span>
                          </p>
                        ) : null}
                        {integration.install_hint && integration.runtime_status === "not_installed" ? (
                          <pre className="overflow-x-auto rounded border bg-muted/40 p-2 text-[10px]">{integration.install_hint}</pre>
                        ) : null}
                        {integration.requires_credentials ? (
                          <p className="text-[11px] text-muted-foreground">
                            Credentials are supplied through environment variables, never stored in this form.
                          </p>
                        ) : null}
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={!can("integration:write")}
                          onClick={() => toggleIntegration.mutate({ kind: integration.kind, enabled: !integration.enabled })}
                        >
                          {integration.enabled ? "Disable" : "Enable"}
                        </Button>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              </>
            ) : null}
          </div>
        ) : null}

        {tab === "system" ? (
          <SystemHealth />
        ) : null}

        {tab === "audit" ? (
          <Card>
            <CardHeader>
              <CardTitle>Audit history</CardTitle>
              <p className="text-xs text-muted-foreground">Append-only record of important actions in this organisation.</p>
            </CardHeader>
            <CardContent className="p-0">
              {audit.isError ? (
                <ErrorState message={errorMessage(audit.error)} onRetry={() => audit.refetch()} />
              ) : (
                <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>When</TableHead>
                        <TableHead>Actor</TableHead>
                        <TableHead>Action</TableHead>
                        <TableHead>Entity</TableHead>
                        <TableHead>Changes</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {audit.isLoading ? (
                        <TableSkeleton rows={8} columns={5} />
                      ) : audit.data && audit.data.items.length > 0 ? (
                        audit.data.items.map((entry) => (
                          <TableRow key={entry.id}>
                            <TableCell className="whitespace-nowrap text-xs text-muted-foreground">{formatDateTime(entry.created_at)}</TableCell>
                            <TableCell className="text-xs">{entry.actor_email ?? "system"}</TableCell>
                            <TableCell className="text-xs font-medium">{humanise(entry.action)}</TableCell>
                            <TableCell className="text-xs text-muted-foreground">
                              {entry.entity_type ? `${entry.entity_type}:${(entry.entity_id ?? "").slice(0, 8)}` : "—"}
                            </TableCell>
                            <TableCell className="max-w-md truncate font-mono text-[10px] text-muted-foreground">
                              {JSON.stringify(entry.changes)}
                            </TableCell>
                          </TableRow>
                        ))
                      ) : (
                        <TableEmpty colSpan={5} message="No audit entries." />
                      )}
                    </TableBody>
                  </Table>
                  {audit.data ? (
                    <Pagination page={audit.data.page} pages={audit.data.pages} total={audit.data.total} pageSize={audit.data.page_size} onPage={setAuditPage} />
                  ) : null}
                </>
              )}
            </CardContent>
          </Card>
        ) : null}

        {tab === "demo" ? (
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Demo content</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <p className="text-muted-foreground">
                  Demo mode creates an explicitly labelled product and a real CycloneDX document from public package
                  coordinates. Vulnerability data is still fetched from public sources; nothing is invented.
                </p>
                {demoStatus.data?.demo_products.length ? (
                  <ul className="space-y-1">
                    {demoStatus.data.demo_products.map((product) => (
                      <li key={product.id} className="rounded border px-2.5 py-1.5">
                        <Badge tone="warning" className="mr-2">Demo</Badge>
                        {product.name}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-muted-foreground">No demo product exists yet.</p>
                )}
                <Button size="sm" onClick={() => seedDemo.mutate()} loading={seedDemo.isPending} disabled={!can("product:write")}>
                  <Sparkles className="h-3.5 w-3.5" /> Seed demo product
                </Button>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>SBOM tooling</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                {(tools.data ?? []).map((tool) => (
                  <div key={tool.name} className="rounded border px-3 py-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px]">{tool.name}</span>
                      <Badge tone={tool.available ? "success" : "warning"}>{tool.available ? tool.version ?? "available" : "not installed"}</Badge>
                    </div>
                    {!tool.available ? (
                      <pre className="mt-1.5 overflow-x-auto text-[10px] text-muted-foreground">{tool.install_hint}</pre>
                    ) : null}
                  </div>
                ))}
                <p className="text-[11px] text-muted-foreground">
                  Generation runs with a timeout and is restricted to the configured workspace directory.
                </p>
              </CardContent>
            </Card>
          </div>
        ) : null}
      </div>

      <Dialog
        open={inviteOpen}
        onClose={() => { setInviteOpen(false); setInviteToken(null); }}
        title="Invite member"
        description="The invite token is shown once. In production this is delivered by email when SMTP is configured."
        size="sm"
        footer={
          <>
            <Button variant="outline" onClick={() => { setInviteOpen(false); setInviteToken(null); }}>
              Close
            </Button>
            <Button onClick={() => sendInvite.mutate()} loading={sendInvite.isPending} disabled={!invite.email}>
              Create invitation
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Email" htmlFor="invite-email">
            <Input id="invite-email" type="email" value={invite.email} onChange={(event) => setInvite({ ...invite, email: event.target.value })} />
          </Field>
          <Field label="Role" htmlFor="invite-role">
            <Select id="invite-role" value={invite.role} onChange={(event) => setInvite({ ...invite, role: event.target.value })}>
              {ROLES.map((role) => (
                <option key={role} value={role}>
                  {humanise(role)}
                </option>
              ))}
            </Select>
          </Field>
          {inviteToken ? (
            <Alert tone="success" title="Invitation created">
              <span className="break-all font-mono text-[10px]">{inviteToken}</span>
            </Alert>
          ) : null}
        </div>
      </Dialog>
    </div>
  );
}
