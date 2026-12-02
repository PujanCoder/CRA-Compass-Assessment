import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";

import { LiveEventFeed } from "@/components/intelligence/live-events";
import { AssistantPanel } from "@/components/intelligence/assistant-panel";

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  url: string;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((message: { data: string }) => void) | null = null;
  closed = false;

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  close() {
    this.closed = true;
  }

  emit(payload: unknown) {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }
}

function wrapper(children: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

const sampleEvent = {
  id: "evt-1",
  type: "vulnerability_discovered",
  severity: "critical",
  title: "CVE-2022-28346 affects Widget",
  message: "Matched django 3.2.0",
  payload: {},
  product_id: "product-1",
  entity_type: "vulnerability",
  entity_id: "vuln-1",
  created_at: "2026-01-01T10:00:00Z",
};

describe("LiveEventFeed", () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.stubGlobal("EventSource", FakeEventSource);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("subscribes to the event stream and renders pushed events", async () => {
    render(wrapper(<LiveEventFeed />));

    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    const source = FakeEventSource.instances[0];
    expect(source.url).toBe("/api/v1/system/events/stream");

    await act(async () => {
      source.emit(sampleEvent);
    });
    expect(await screen.findByText("CVE-2022-28346 affects Widget")).toBeInTheDocument();
    expect(screen.getByText("Live")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /open finding/i })).toHaveAttribute("href", "/vulnerabilities/vuln-1");
  });

  it("does not duplicate an event delivered twice", async () => {
    render(wrapper(<LiveEventFeed />));
    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    const source = FakeEventSource.instances[0];
    await act(async () => {
      source.emit(sampleEvent);
      source.emit(sampleEvent);
    });
    await screen.findByText("CVE-2022-28346 affects Widget");
    expect(screen.getAllByText("CVE-2022-28346 affects Widget")).toHaveLength(1);
  });

  it("falls back to polling when the stream fails", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ events: [sampleEvent] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(wrapper(<LiveEventFeed />));
    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    await act(async () => {
      FakeEventSource.instances[0].onerror?.();
    });

    expect(await screen.findByText(/Polling/)).toBeInTheDocument();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/v1/system/events?limit=12", expect.anything()));
  });
});

describe("AssistantPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the deterministic answer with its grounding", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.startsWith("/api/v1/assistant/capabilities")) {
        return new Response(
          JSON.stringify({ ai_enabled: false, model: null, intents: ["Explain CVE-2022-28346"] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          question: "Explain CVE-2022-28346",
          answer: "CVE-2022-28346 (critical, CVSS 9.8) affects django 3.2.0.",
          grounding: [{ type: "vulnerability", id: "vuln-1", canonical_id: "CVE-2022-28346" }],
          generated_by: "rules",
          ai_enabled: false,
          disclaimer: "Answers are derived from stored records only.",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(wrapper(<AssistantPanel />));
    const button = await screen.findByRole("button", { name: /ask/i });
    expect(button).toBeDisabled();

    const box = screen.getByLabelText(/question for the evidence assistant/i);
    await userEvent.type(box, "Explain CVE-2022-28346");
    await userEvent.click(screen.getByRole("button", { name: /ask/i }));

    expect(await screen.findByText(/CVE-2022-28346 \(critical, CVSS 9.8\)/)).toBeInTheDocument();
    expect(screen.getByText("Deterministic answer")).toBeInTheDocument();
    expect(screen.getByText(/derived from stored records/i)).toBeInTheDocument();
  });
});
