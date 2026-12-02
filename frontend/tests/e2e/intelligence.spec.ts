import { expect, test } from "@playwright/test";

const password = "E2ePassword2026!";

const sbomV1 = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: { component: { type: "application", name: "e2e-app", version: "1.0.0" } },
  components: [
    { type: "library", name: "requests", version: "2.31.0", purl: "pkg:pypi/requests@2.31.0" },
    { type: "library", name: "log4j-core", version: "2.17.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1" },
  ],
});

const sbomV2 = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: { component: { type: "application", name: "e2e-app", version: "1.1.0" } },
  components: [
    { type: "library", name: "requests", version: "2.33.0", purl: "pkg:pypi/requests@2.33.0" },
    { type: "library", name: "log4j-core", version: "2.17.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1" },
    { type: "library", name: "axios", version: "1.6.0", purl: "pkg:npm/axios@1.6.0" },
  ],
});

test.describe("continuous intelligence screens", () => {
  test.setTimeout(150_000);

  test("SBOM comparison never reports an unscanned document as resolved", async ({ page }) => {
    await page.goto("/register");
    await page.getByLabel(/full name/i).fill("E2E Compare");
    await page.getByLabel(/work email/i).fill(`e2e-compare-${Date.now()}@example.com`);
    await page.getByLabel(/organisation/i).fill("E2E Compare Labs");
    await page.getByLabel(/^password$/i).fill(password);
    await page.getByLabel(/confirm password/i).fill(password);
    await page.getByRole("button", { name: /create account/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    await page.goto("/products");
    await page.getByRole("button", { name: /new product|create product/i }).first().click();
    await page.getByLabel(/product name/i).fill("E2E Gateway");
    await page.getByLabel(/^version$/i).fill("1.0.0");
    await page.getByLabel(/new product/i).getByRole("button", { name: /^create product$/i }).click();
    await expect(page.getByRole("link", { name: /e2e gateway/i }).first()).toBeVisible({ timeout: 15_000 });

    for (const [name, body] of [
      ["e2e-1.0.0.json", sbomV1],
      ["e2e-1.1.0.json", sbomV2],
    ] as const) {
      await page.goto("/sboms");
      await page.getByRole("button", { name: /upload sbom/i }).first().click();
      await page.getByLabel(/^product$/i).selectOption({ index: 1 });
      await page.getByLabel(/sbom file/i).setInputFiles({
        name,
        mimeType: "application/json",
        buffer: Buffer.from(body),
      });
      await page.getByRole("button", { name: /upload and parse/i }).click();
      await expect(page.getByRole("link", { name: new RegExp(name) })).toBeVisible({ timeout: 20_000 });
    }

    await page.goto("/sboms/compare");
    const selects = page.locator("main select");
    await selects.nth(0).selectOption({ index: 1 });
    await selects.nth(1).selectOption({ index: 1 });
    await selects.nth(2).selectOption({ index: 2 });

    // Neither SBOM was synced, so the page must say so instead of implying
    // the vulnerability set is unchanged.
    await expect(page.getByText(/findings are not compared/i)).toBeVisible();
    await expect(page.getByText(/neither document has been scanned/i)).toBeVisible();
    await expect(page.getByText("axios", { exact: true })).toBeVisible();
    await expect(page.getByText("2.31.0").first()).toBeVisible();
    await expect(page.getByText("2.33.0").first()).toBeVisible();
  });

  test("product risk tab and system health render from the API", async ({ page }) => {
    await page.goto("/register");
    await page.getByLabel(/full name/i).fill("E2E Risk");
    await page.getByLabel(/work email/i).fill(`e2e-risk-${Date.now()}@example.com`);
    await page.getByLabel(/organisation/i).fill("E2E Risk Labs");
    await page.getByLabel(/^password$/i).fill(password);
    await page.getByLabel(/confirm password/i).fill(password);
    await page.getByRole("button", { name: /create account/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    // Seed demo data so the risk panel has findings to score.
    await page.getByRole("button", { name: /seed demo data/i }).click();
    await expect(page.getByText(/demo payment gateway/i).first()).toBeVisible({ timeout: 30_000 });

    await page.goto("/products");
    await page.getByRole("link", { name: /demo payment gateway/i }).first().click();
    await page.getByRole("tab", { name: /risk & attack surface/i }).click();

    await expect(page.getByText(/contextual risk/i)).toBeVisible();
    await expect(page.getByText(/why this score/i)).toBeVisible();
    await expect(page.getByText(/cra-compass-contextual-v1/).first()).toBeVisible();
    await expect(page.getByText(/attack surface/i).first()).toBeVisible();
    await expect(page.getByText(/hypotheses, not demonstrated attacks/i).first()).toBeVisible();

    await page.goto("/settings");
    await page.getByRole("tab", { name: /system health/i }).click();
    await expect(page.getByText(/intelligence sources/i)).toBeVisible();
    for (const source of ["osv", "nvd", "kev", "epss"]) {
      await expect(page.getByRole("cell", { name: source, exact: true })).toBeVisible();
    }
    await expect(page.getByText(/recent background jobs/i)).toBeVisible();
  });
});
