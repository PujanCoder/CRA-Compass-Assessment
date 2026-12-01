"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { toast } from "sonner";

import { ApiError, ORG_STORAGE_KEY, api, getActiveOrgId } from "@/lib/api";
import type { AuthResponse, MeResponse, Organisation } from "@/lib/types";

type AuthContextValue = {
  me: MeResponse | undefined;
  isLoading: boolean;
  isAuthenticated: boolean;
  role: string | null;
  organisation: Organisation | null;
  organisations: Organisation[];
  can: (permission: string) => boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: {
    email: string;
    password: string;
    full_name: string;
    organisation_name?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  switchOrganisation: (organisationId: string) => void;
};

const PERMISSIONS: Record<string, string[]> = {
  viewer: [
    "product:read",
    "sbom:read",
    "vulnerability:read",
    "assessment:read",
    "vex:read",
    "evidence:read",
    "compliance:read",
    "incident:read",
  ],
  security_analyst: [
    "product:read",
    "product:write",
    "sbom:read",
    "sbom:write",
    "vulnerability:read",
    "vulnerability:sync",
    "assessment:read",
    "assessment:write",
    "vex:read",
    "vex:write",
    "evidence:read",
    "evidence:write",
    "compliance:read",
    "incident:read",
    "incident:write",
  ],
  compliance_officer: [
    "product:read",
    "product:write",
    "sbom:read",
    "vulnerability:read",
    "assessment:read",
    "assessment:review",
    "vex:read",
    "vex:write",
    "evidence:read",
    "evidence:write",
    "compliance:read",
    "compliance:write",
    "incident:read",
    "incident:write",
    "report:approve",
    "audit:read",
  ],
  org_admin: ["*"],
  super_admin: ["*"],
};

const AuthContext = React.createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const router = useRouter();

  const { data, isLoading, error } = useQuery<MeResponse>({
    queryKey: ["me"],
    queryFn: () => api.get<MeResponse>("/api/v1/auth/me"),
    retry: false,
    staleTime: 30_000,
  });

  React.useEffect(() => {
    if (error instanceof ApiError && error.status === 401) {
      queryClient.setQueryData(["me"], undefined);
    }
  }, [error, queryClient]);

  React.useEffect(() => {
    const handler = () => {
      queryClient.setQueryData(["me"], undefined);
      const publicPaths = ["/", "/login", "/register", "/features", "/pricing", "/docs"];
      if (!publicPaths.includes(window.location.pathname)) {
        router.push("/login");
      }
    };
    window.addEventListener("cra:unauthorized", handler);
    return () => window.removeEventListener("cra:unauthorized", handler);
  }, [queryClient, router]);

  const login = React.useCallback(
    async (email: string, password: string) => {
      const response = await api.post<AuthResponse>("/api/v1/auth/login", { email, password });
      if (response.organisation) {
        window.localStorage.setItem(ORG_STORAGE_KEY, response.organisation.id);
      }
      await queryClient.invalidateQueries();
      router.push("/dashboard");
    },
    [queryClient, router],
  );

  const register = React.useCallback(
    async (payload: { email: string; password: string; full_name: string; organisation_name?: string }) => {
      const response = await api.post<AuthResponse>("/api/v1/auth/register", payload);
      if (response.organisation) {
        window.localStorage.setItem(ORG_STORAGE_KEY, response.organisation.id);
      }
      await queryClient.invalidateQueries();
      router.push("/dashboard");
    },
    [queryClient, router],
  );

  const logout = React.useCallback(async () => {
    try {
      await api.post("/api/v1/auth/logout");
    } catch {
      // A revoked session is equivalent to a successful logout.
    }
    window.localStorage.removeItem(ORG_STORAGE_KEY);
    queryClient.clear();
    router.push("/login");
    toast.success("Signed out");
  }, [queryClient, router]);

  const switchOrganisation = React.useCallback(
    (organisationId: string) => {
      window.localStorage.setItem(ORG_STORAGE_KEY, organisationId);
      queryClient.clear();
      window.location.reload();
    },
    [queryClient],
  );

  const role = data?.role ?? null;
  const can = React.useCallback(
    (permission: string) => {
      if (!role) return false;
      const granted = PERMISSIONS[role] ?? [];
      return granted.includes("*") || granted.includes(permission);
    },
    [role],
  );

  const value: AuthContextValue = {
    me: data,
    isLoading,
    isAuthenticated: Boolean(data),
    role,
    organisation: data?.organisation ?? null,
    organisations: data?.organisations ?? [],
    can,
    login,
    register,
    logout,
    switchOrganisation,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = React.useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}

export function useActiveOrgId() {
  const [orgId, setOrgId] = React.useState<string | null>(null);
  React.useEffect(() => setOrgId(getActiveOrgId()), []);
  return orgId;
}

export function useRegisterOrganisation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: { name: string; description?: string }) =>
      api.post<Organisation>("/api/v1/organisations", payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      toast.success("Organisation created");
    },
    onError: (error: Error) => toast.error(error.message),
  });
}
