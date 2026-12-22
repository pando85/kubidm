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
        actionTimeout: 15_000,
        navigationTimeout: 30_000,
        ...devices["Desktop Chrome"],
        baseURL: process.env.KUBIDM_UI_BASE_URL || "https://localhost:8443",
        ignoreHTTPSErrors: true,
        trace: "retain-on-failure",
        screenshot: "only-on-failure",
    },
});
