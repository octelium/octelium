import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "playwright/test";
import { build, preview, type PreviewServer } from "vite";

const root = fileURLToPath(new URL("../", import.meta.url));

for (const mode of ["production", "development"]) {
  test.describe(`WebRDP ${mode} build`, () => {
    let directory: string;
    let server: PreviewServer;
    let origin: string;
    let errors: string[];
    let connections: string[];

    test.beforeAll(async () => {
      test.setTimeout(120_000);
      directory = await mkdtemp(join(tmpdir(), "webrdp-client-"));
      await build({
        root,
        mode,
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
      connections = [];
      page.on("pageerror", (error) => errors.push(error.message));
      await page.routeWebSocket(/.*/, (socket) => {
        connections.push(socket.url());
        socket.close({ code: 1000, reason: "Test connection closed" });
      });
    });

    test.afterEach(() => {
      expect(errors).toEqual([]);
    });

    test("loads the patched RDP backend and retries a failed connection", async ({ page }) => {
      await page.goto(`${origin}/?rdpLogLevel=OFF`);
      await expect(page.getByRole("heading", { name: "Secure remote desktop", exact: true })).toBeVisible();
      await expect(page.getByRole("status")).toHaveText("Connection failed");
      await expect(page.getByRole("alert")).toContainText("We couldn't start the remote desktop session. Please try again.");
      await expect(page.locator("iron-remote-desktop")).toHaveCount(1);
      expect(connections).toEqual([`${origin.replace(/^http/, "ws")}/ws`]);

      await page.getByRole("button", { name: "Try again", exact: true }).click();
      await expect.poll(() => connections.length).toBe(2);
      await expect(page.getByRole("status")).toHaveText("Connection failed");
      await expect(page.getByRole("button", { name: "Try again", exact: true })).toBeEnabled();
    });

    test("keeps the server-provided WebSocket path on the current origin", async ({ page }) => {
      await page.addInitScript(() => {
        (window as Window & { __OCTELIUM_RDP_WEB__?: unknown }).__OCTELIUM_RDP_WEB__ = {
          webSocketPath: " //gateway.example.test/rdp ",
          destination: " windows.internal:3389 ",
        };
      });
      await page.goto(`${origin}/?rdpLogLevel=OFF`);
      await expect(page.getByRole("status")).toHaveText("Connection failed");
      expect(connections).toEqual([`${origin.replace(/^http/, "ws")}/gateway.example.test/rdp`]);
    });

    test("keeps the retry controls usable on a small screen", async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 568 });
      await page.goto(`${origin}/?rdpLogLevel=OFF`);
      await expect(page.getByRole("status")).toHaveText("Connection failed");
      await expect(page.getByRole("button", { name: "Try again", exact: true })).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      await expect(page.getByRole("heading", { name: "Secure remote desktop", exact: true }))
        .toHaveCSS("font-family", /^Ubuntu/);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    });

    test("explains when the RDP backend cannot be loaded", async ({ page }) => {
      await page.route(/\/assets\/iron-remote-desktop-rdp-[^/]+\.js/, (route) => route.abort());
      await page.goto(`${origin}/?rdpLogLevel=OFF`);
      await expect(page.getByRole("status")).toHaveText("RDP client unavailable");
      await expect(page.getByRole("alert")).toContainText("We couldn't load the secure remote desktop client. Please try again or reload the page.");
      await expect(page.getByRole("button", { name: "Try again", exact: true })).toBeEnabled();
      expect(connections).toEqual([]);
    });
  });
}
