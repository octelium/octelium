import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "playwright/test";
import { build, preview, type PreviewServer } from "vite";

const root = fileURLToPath(new URL("../", import.meta.url));

test.describe("Login production build", () => {
  test.describe.configure({ mode: "serial" });

  let directory: string;
  let server: PreviewServer;
  let origin: string;
  let errors: string[];

  test.beforeAll(async () => {
    test.setTimeout(120_000);
    directory = await mkdtemp(join(tmpdir(), "authserver-production-"));
    await build({
      root,
      mode: "production",
      logLevel: "silent",
      build: { outDir: directory },
    });
    server = await preview({
      root,
      logLevel: "silent",
      build: { outDir: directory },
      preview: { host: "127.0.0.1", port: 0 },
    });
    origin = server.resolvedUrls!.local[0].replace(/\/$/, "");
  });

  test.afterAll(async () => {
    await server?.close();
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  test.beforeEach(async ({ page }) => {
    errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.addInitScript(() => {
      window.__OCTELIUM_GLOBALS__ = { cluster: { domain: "example.test" } };
      (window as Window & { __OCTELIUM_STATE__?: unknown }).__OCTELIUM_STATE__ = {
        domain: "example.test",
        identityProviders: [{ uid: "github", displayName: "GitHub" }],
        isPasskeyLoginEnabled: true,
      };
    });
  });

  test.afterEach(() => {
    expect(errors).toEqual([]);
  });

  test("renders server sign-in methods and persists the appearance", async ({ page }) => {
    await page.goto(`${origin}/login`);
    await expect(page.getByRole("heading", { name: "Sign in to Octelium" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Continue with GitHub", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Continue with a passkey", exact: true })).toBeVisible();

    await page.getByRole("radiogroup", { name: "Appearance" })
      .locator("label").filter({ hasText: "Dark" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-mantine-color-scheme", "dark");
    await page.reload();
    await expect(page.getByRole("radio", { name: "Dark", exact: true })).toBeChecked();
    await expect(page.locator("html")).toHaveAttribute("data-mantine-color-scheme", "dark");
  });

  test("reports a failed sign-in and sends the original query", async ({ page }) => {
    let request: unknown;
    await page.route("**/begin", (route) => {
      request = route.request().postDataJSON();
      return route.fulfill({ status: 500 });
    });
    await page.goto(`${origin}/login?returnTo=%2Fauthenticators`);
    const signIn = page.getByRole("button", { name: "Continue with GitHub", exact: true });
    await signIn.click();
    await expect(page.getByRole("alert")).toHaveText("Could not sign in. Please try again.");
    expect(request).toMatchObject({
      uid: "github",
      query: "returnTo=%2Fauthenticators",
      userAgent: await page.evaluate(() => navigator.userAgent),
    });
    await expect(signIn).toBeEnabled();
  });

  test("loads the denied route with the server's Portal link", async ({ page }) => {
    await page.goto(`${origin}/denied`);
    await expect(page.getByRole("heading", { name: "Access denied", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to the Octelium Portal", exact: true }))
      .toHaveAttribute("href", "https://portal.example.test");
  });
});
