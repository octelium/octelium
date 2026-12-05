import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { build, preview } from "vite";

const root = fileURLToPath(new URL("../", import.meta.url));

describe("Portal production build", () => {
  let directory;
  let server;
  let browser;
  let context;
  let page;
  let origin;
  let errors;

  before(async () => {
    directory = await mkdtemp(join(tmpdir(), "portal-production-"));
    await build({
      root,
      mode: "production",
      logLevel: "silent",
      plugins: [
        {
          name: "portal-test-entry",
          transformIndexHtml: {
            order: "pre",
            handler: (html) =>
              html.replace("/src/main.tsx", "/tests/fixtures/portal.tsx"),
          },
        },
      ],
      build: { outDir: directory },
    });
    server = await preview({
      root,
      logLevel: "silent",
      build: { outDir: directory },
      preview: { host: "127.0.0.1", port: 0 },
    });
    origin = server.resolvedUrls.local[0].replace(/\/$/, "");
    browser = await chromium.launch();
  });

  after(async () => {
    await browser?.close();
    if (server)
      await new Promise((resolve) => server.httpServer.close(resolve));
    if (directory) await rm(directory, { recursive: true, force: true });
  });

  beforeEach(async () => {
    context = await browser.newContext({
      viewport: { width: 1440, height: 1000 },
      reducedMotion: "reduce",
    });
    page = await context.newPage();
    page.setDefaultTimeout(10_000);
    errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(message.text());
    });
    await page.addInitScript(() => {
      window.__OCTELIUM_GLOBALS__ = { cluster: { domain: "example.com" } };
    });
  });

  afterEach(async () => {
    await context?.close();
    assert.deepEqual(errors, []);
  });

  it("navigates between the bundled Services, Namespaces and Settings pages", async () => {
    await page.goto(origin);
    await page.waitForURL(`${origin}/services`);
    await page.getByText("1–10 of 16", { exact: true }).waitFor();
    assert.equal(await page.title(), "Services · Octelium Portal");

    await page.getByRole("link", { name: "Namespaces", exact: true }).click();
    await page.getByRole("list", { name: "Namespaces", exact: true }).waitFor();
    assert.equal(await page.title(), "Namespaces · Octelium Portal");

    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await page.getByText("Alice Morgan", { exact: true }).first().waitFor();
    assert.equal(await page.title(), "Settings · Octelium Portal");
  });

  it("filters Services and expands their details in the production bundle", async () => {
    await page.goto(`${origin}/services`);
    await page.getByText("1–10 of 16", { exact: true }).waitFor();
    await page
      .getByRole("combobox", { name: "Filter by Namespace", exact: true })
      .click();
    await page
      .getByRole("option", { name: "production (Production)", exact: true })
      .click();
    await page.waitForURL(
      (url) => url.searchParams.get("namespace") === "production",
    );
    await page
      .getByRole("combobox", { name: "Filter by type", exact: true })
      .click();
    await page.getByRole("option", { name: "PostgreSQL", exact: true }).click();
    await page.waitForURL((url) => url.searchParams.get("type") === "POSTGRES");
    await page
      .getByRole("button", {
        name: "Show details of postgres.production",
        exact: true,
      })
      .click();
    await page
      .getByText("psql -h postgres.production", { exact: true })
      .waitFor();
    assert.equal(
      await page
        .getByRole("list", { name: "Services", exact: true })
        .getByRole("listitem")
        .count(),
      1,
    );
    await page
      .getByText("postgres.production.local.example.com", { exact: true })
      .waitFor();
  });
});
