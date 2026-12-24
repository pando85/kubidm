import { expect, test } from "./playwright.mjs";

test("guided UI CSP remains self-hosted and worker-free", async ({ request }) => {
    const response = await request.get("/ui/_lab");
    expect(response.ok()).toBe(true);
    const csp = response.headers()["content-security-policy"] || "";

    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).toContain("worker-src 'none'");

    for (const forbidden of ["unpkg.com", "jsdelivr.net"]) {
        expect(csp).not.toContain(forbidden);
    }
});
