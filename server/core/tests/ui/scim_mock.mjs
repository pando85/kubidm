// A system that gets people and groups with SCIM, as far as the browser tests need one.
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";

async function bodyOf(request) {
    let text = "";
    for await (const part of request) text += part;
    return text ? JSON.parse(text) : null;
}

/** Start one on this machine. With an `error`, it answers everything with that. */
export async function startTarget({ error } = {}) {
    const resources = { Users: new Map(), Groups: new Map() };
    const seen = { reads: 0, writes: 0 };
    let held = Promise.resolve();

    const answer = async (request) => {
        const { pathname } = new URL(request.url, "http://localhost");
        const [, kind, id] = pathname.match(/^\/scim\/v2\/(Users|Groups)(?:\/(.+))?$/) || [];
        const body = await bodyOf(request);
        seen[request.method === "GET" ? "reads" : "writes"] += 1;
        if (error) return [500, { status: "500", detail: error }];
        if (!kind) return [404, { status: "404", detail: "Not found" }];
        const all = resources[kind];
        switch (request.method) {
            case "GET":
                return [200, { totalResults: all.size, startIndex: 1, Resources: [...all.values()] }];
            case "POST": {
                const created = { ...body, id: randomUUID() };
                all.set(created.id, created);
                return [201, created];
            }
            case "PUT":
                all.set(id, { ...body, id });
                return [200, all.get(id)];
            case "DELETE":
                all.delete(id);
                return [204];
            default:
                return [204];
        }
    };

    const server = createServer(async (request, response) => {
        const [status, body] = await answer(request);
        await held;
        response.writeHead(status, { "content-type": "application/scim+json" });
        response.end(body && JSON.stringify(body));
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

    return {
        address: `http://127.0.0.1:${server.address().port}/scim/v2`,
        reads: () => seen.reads,
        writes: () => seen.writes,
        /** Answer nothing until the function that this returns is called. */
        hold: () => {
            let release;
            held = new Promise((resolve) => (release = resolve));
            return release;
        },
        /** What it holds, by name. */
        names: () =>
            [...resources.Users.values(), ...resources.Groups.values()]
                .map((resource) => resource.userName || resource.displayName)
                .sort(),
        stop: () => {
            server.closeAllConnections();
            server.close();
        },
    };
}
