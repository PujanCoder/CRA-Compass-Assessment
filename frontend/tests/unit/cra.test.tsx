import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";

import type { CraProfile, ReleaseAssessment } from "@/lib/types";

const getMock = vi.fn();

vi.mock("@/lib/api", () => ({
  api: { get: (...args: unknown[]) => getMock(...args), post: vi.fn(), patch: vi.fn() },
  errorMessage: (error: unknown) => String(error),
}));

vi.mock("@/components/auth", () => ({
  useAuth: () => ({ can: () => true }),
}));

const { CraProfilePanel } = await import("@/components/cra/cra-profile-panel");
const { ReleaseGatePanel } = await import("@/components/cra/release-gate-panel");

const DISCLAIMER =
  "This screening is a preliminary reading of Regulation (EU) 2024/2847 produced from the facts you declared.";

const profile = {
  id: "profile-1",
  product_id: "product-1",
  version: 1,
  is_current: true,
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
  category_id: "cat-1",
  harmonised_standards_applied: false,
  foss_documentation_public: false,
  applicability: "in_scope",
  classification: "important_class_ii",
  conformity_route: "eu_type_examination",
  confidence: "high",
  reasoning: [
    {
      rule: "annex.category",
      citation: "Annex III, class II, item 2",
      outcome: "important_class_ii",
      detail: "The declared category is an Annex III class II category.",
    },
  ],
  open_questions: [],
  missing_information: [],
  review_status: "pending",
  reviewed_at: null,
  reviewer_notes: null,
  source_url: "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng",
  source_document_version: "Regulation (EU) 2024/2847 (OJ L, 10.12.2024)",
  created_at: "2026-01-01T10:00:00Z",
  category: null,
} satisfies CraProfile;

const assessment = {
  id: "assessment-1",
  product_id: "product-1",
  product_version: "2.1.0",
  policy_id: null,
  status: "blocked",
  checks: [
    {
      key: "sbom_present",
      label: "Software bill of materials available",
      status: "fail",
      detail: "No SBOM has been uploaded or generated for this product.",
      citation: "Article 13(23)",
    },
  ],
  summary: "Release blocked by 1 check(s): Software bill of materials available.",
  metrics: {},
  accepted_risks: [],
  approved_at: null,
  approval_notes: null,
  created_at: "2026-01-01T10:00:00Z",
  product_name: "Smoke Gateway",
} satisfies ReleaseAssessment;

function wrapper(children: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

describe("CraProfilePanel", () => {
  beforeEach(() => {
    getMock.mockReset();
    getMock.mockImplementation((path: string) => {
      if (path.endsWith("/cra-profile")) {
        return Promise.resolve({ current: profile, history: [profile], disclaimer: DISCLAIMER });
      }
      return Promise.resolve([]);
    });
  });

  it("renders the reading, its citations and the review control", async () => {
    render(wrapper(<CraProfilePanel productId="product-1" />));

    const classification = await screen.findAllByText("Important class II (Annex III)");
    expect(classification.length).toBeGreaterThan(0);
    expect(screen.getByText("EU type-examination (Annex VIII)")).toBeTruthy();
    expect(screen.getByText("Annex III, class II, item 2")).toBeTruthy();
    expect(screen.getByText(/preliminary reading of Regulation/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /approve/i })).toBeTruthy();
    expect(screen.getByRole("link", { name: /EUR-Lex/ })).toBeTruthy();
  });

  it("shows the screening form when nothing has been recorded", async () => {
    getMock.mockImplementation((path: string) => {
      if (path.endsWith("/cra-profile")) {
        return Promise.resolve({ current: null, history: [], disclaimer: DISCLAIMER });
      }
      return Promise.resolve([]);
    });

    render(wrapper(<CraProfilePanel productId="product-2" />));

    expect(await screen.findByText("Screen this product against the CRA")).toBeTruthy();
    expect(screen.getByRole("button", { name: /record screening/i })).toBeTruthy();
  });
});

describe("ReleaseGatePanel", () => {
  beforeEach(() => {
    getMock.mockReset();
    getMock.mockImplementation((path: string) => {
      if (path.endsWith("/release-assessments")) return Promise.resolve([assessment]);
      return Promise.resolve([]);
    });
  });

  it("lists failing checks with their citation and withholds approval when blocked", async () => {
    render(wrapper(<ReleaseGatePanel productId="product-1" defaultVersion="2.1.0" />));

    expect(await screen.findByText("Software bill of materials available")).toBeTruthy();
    expect(screen.getByText("Article 13(23)")).toBeTruthy();
    expect(screen.getByText(/cannot be approved/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /approve release/i })).toBeNull();
  });
});
