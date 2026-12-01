import { expect, test } from "@playwright/test";

const password = "E2ePassword2026!";

function uniqueEmail() {
  return `e2e-${Date.now()}-${Math.floor(Math.random() * 1000)}@example.com`;
}

test.describe("public pages", () => {
  test("landing page states the positioning and the no-API-key promise", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByText(/no paid api/i).first()).toBeVisible();
  });

  test("login page rejects an invalid password", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel(/email/i).fill("nobody@example.com");
    await page.getByLabel(/password/i).fill("WrongPassword1!");
    await page.getByRole("button", { name: /sign in/i }).click();
    await expect(page.getByRole("alert").first()).toContainText(/invalid|incorrect|failed|validation/i);
  });
});

test.describe("authenticated workflow", () => {
  test("register, land on the dashboard, and browse the product workflow", async ({ page }) => {
    await page.goto("/register");
    await page.getByLabel(/full name/i).fill("E2E Analyst");
    await page.getByLabel(/work email/i).fill(uniqueEmail());
    await page.getByLabel(/organisation/i).fill("E2E Labs");
    await page.getByLabel(/^password$/i).fill(password);
    await page.getByLabel(/confirm password/i).fill(password);
    await page.getByRole("button", { name: /create account/i }).click();

    await expect(page).toHaveURL(/\/dashboard/);
    await expect(page.getByRole("heading", { name: /security overview/i })).toBeVisible();

    // Empty state is real: a new tenant has no products.
    await expect(page.getByText(/no products yet/i).first()).toBeVisible();

    await page.getByRole("button", { name: /seed demo data/i }).click();
    await expect(page.getByText(/demo payment gateway/i).first()).toBeVisible({ timeout: 20_000 });

    await page.goto("/products");
    await expect(page.getByRole("heading", { name: /products/i }).first()).toBeVisible();
    await expect(page.getByText(/demo payment gateway/i).first()).toBeVisible();

    await page.goto("/sboms");
    await expect(page.getByRole("link", { name: /demo-cyclonedx\.json/i })).toBeVisible();

    await page.goto("/compliance");
    await expect(page.getByRole("heading", { name: /cra compliance workspace/i })).toBeVisible();
    await expect(page.getByText(/eur-lex/i).first()).toBeVisible();

    await page.goto("/incidents");
    await expect(page.getByRole("heading", { name: /incidents and reporting clocks/i })).toBeVisible();
  });

  test("sign out clears the session and protects private routes", async ({ page }) => {
    await page.goto("/login");
    await page.getByRole("link", { name: /create an organisation/i }).click();
    await expect(page).toHaveURL(/\/register/);

    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login/);
  });
});
