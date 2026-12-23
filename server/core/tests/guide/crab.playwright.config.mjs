import { defineConfig, devices } from "@playwright/test";

// The crab that moves about on the page. It needs a server with KUBIDM_GUIDED_UI=full and
// KUBIDM_GUIDED_MOTION=auto, which is what an installation without any settings has.
export default defineConfig({
    testDir: ".",
    testMatch: /crab_\w+\.e2e\.mjs$/,
    timeout: 240_000,
    expect: { timeout: 10_000 },
    fullyParallel: true,
    // Each person can be made only once.
    retries: 0,
    reporter: process.env.CI
        ? [["line"], ["html", { open: "never", outputFolder: "../../playwright-report-crab" }]]
        : "line",
    outputDir: "../../test-results-crab",
    use: {
        actionTimeout: 15_000,
        navigationTimeout: 30_000,
        baseURL: process.env.KUBIDM_UI_BASE_URL || "https://localhost:8443",
        ignoreHTTPSErrors: true,
        trace: "retain-on-failure",
        screenshot: "only-on-failure",
    },
    projects: [
        { name: "chromium", use: { ...devices["Desktop Chrome"] } },
        { name: "webkit", use: { ...devices["Desktop Safari"] } },
    ],
});
