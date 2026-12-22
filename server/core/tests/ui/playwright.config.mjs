import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
    testDir: ".",
    testMatch: /\.e2e\.mjs$/,
    timeout: 30_000,
    expect: { timeout: 5_000 },
    workers: 1,
    reporter: process.env.CI
        ? [["line"], ["html", { open: "never", outputFolder: "../../playwright-report" }]]
        : "line",
    outputDir: "../../test-results",
    use: {
        ...devices["Desktop Chrome"],
        baseURL: process.env.KUBIDM_UI_BASE_URL || "https://localhost:8443",
        launchOptions: { executablePath: process.env.KUBIDM_E2E_CHROMIUM || undefined },
        ignoreHTTPSErrors: true,
        trace: "retain-on-failure",
        screenshot: "only-on-failure",
    },
});
