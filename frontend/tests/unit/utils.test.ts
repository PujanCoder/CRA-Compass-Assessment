import { describe, expect, it } from "vitest";

import { formatDate, formatDateTime, humanise, percent, relativeTime, severityStyles, statusStyles } from "@/lib/utils";

describe("formatDate", () => {
  it("returns an em dash for missing or invalid values", () => {
    expect(formatDate(null)).toBe("—");
    expect(formatDate(undefined)).toBe("—");
    expect(formatDate("not-a-date")).toBe("—");
  });

  it("formats an ISO timestamp in a stable en-GB shape", () => {
    expect(formatDate("2026-03-04T10:00:00Z")).toMatch(/4 Mar 2026/);
    expect(formatDateTime("2026-03-04T10:00:00Z")).toMatch(/4 Mar 2026/);
  });
});

describe("relativeTime", () => {
  it("describes a future deadline in hours", () => {
    const future = new Date(Date.now() + 2 * 3600 * 1000).toISOString();
    expect(relativeTime(future)).toContain("hour");
  });

  it("describes a past deadline", () => {
    const past = new Date(Date.now() - 3 * 24 * 3600 * 1000).toISOString();
    expect(relativeTime(past)).toContain("day");
  });

  it("falls back to an em dash", () => {
    expect(relativeTime(null)).toBe("—");
  });
});

describe("humanise", () => {
  it("converts snake_case enum values into sentence case", () => {
    expect(humanise("potentially_affected")).toBe("Potentially Affected");
    expect(humanise("early_warning")).toBe("Early Warning");
  });

  it("handles empty input", () => {
    expect(humanise(null)).toBe("—");
  });
});

describe("percent", () => {
  it("formats a ratio with the requested precision", () => {
    expect(percent(12.345)).toBe("12.3%");
    expect(percent(12.345, 2)).toBe("12.35%");
  });

  it("keeps unknown values explicit", () => {
    expect(percent(null)).toBe("—");
  });
});

describe("style maps", () => {
  it("distinguishes every severity level", () => {
    const classes = ["critical", "high", "medium", "low"].map((key) => severityStyles[key]);
    expect(new Set(classes).size).toBe(4);
  });

  it("covers the assessment and review states used by the UI", () => {
    for (const key of ["confirmed_affected", "not_affected", "pending", "approved", "rejected"]) {
      expect(statusStyles[key]).toBeTruthy();
    }
  });
});
