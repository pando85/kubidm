// People, groups and access requests for the browser tests, made with the API of the server.
import { expect } from "../guide/playwright.mjs";
import { codeFor } from "./steps.mjs";

export const PASSWORD = "correct-Tidal-88-lantern!";

async function send(request, method, path, { token, data, headers } = {}) {
    const response = await request.fetch(path, {
        method,
        headers: {
            "content-type": "application/json",
            ...(token && { authorization: `Bearer ${token}` }),
            ...headers,
        },
        // As text, because Playwright would send a string without the quotes.
        data: data === undefined ? undefined : JSON.stringify(data),
    });
    const text = await response.text();
    expect(response.ok(), `${method} ${path}: ${response.status()} ${text}`).toBe(true);
    return { body: text ? JSON.parse(text) : null, headers: response.headers() };
}

/** The token of a session that may change things. `secret` is that of the authenticator app. */
async function signIn(request, name, password, secret) {
    const begun = await send(request, "POST", "/v1/auth", {
        data: { step: { init2: { username: name, issue: "token", privileged: true } } },
    });
    const headers = { "x-kubidm-auth-session-id": begun.headers["x-kubidm-auth-session-id"] };
    const step = async (data) => (await send(request, "POST", "/v1/auth", { headers, data: { step: data } })).body;
    await step({ begin: secret ? "passwordmfa" : "password" });
    if (secret) await step({ cred: { totp: Number(codeFor(secret)) } });
    const done = await step({ cred: { password } });
    return done.state.success;
}

/**
 * The token of a session that can only read and can't be unlocked, like those of people who sign in
 * through another identity provider.
 */
export async function readOnlyToken(request) {
    const begun = await send(request, "POST", "/v1/auth", {
        data: { step: { init2: { username: "anonymous", issue: "token", privileged: false } } },
    });
    const headers = { "x-kubidm-auth-session-id": begun.headers["x-kubidm-auth-session-id"] };
    const step = async (data) => (await send(request, "POST", "/v1/auth", { headers, data: { step: data } })).body;
    await step({ begin: "anonymous" });
    return (await step({ cred: "anonymous" })).state.success;
}

/** What one person can do with the API. */
class Session {
    constructor(request, token) {
        this.request = request;
        this.token = token;
    }

    async get(path) {
        return (await send(this.request, "GET", path, { token: this.token })).body;
    }

    async post(path, data) {
        return (await send(this.request, "POST", path, { token: this.token, data })).body;
    }

    async put(path, data) {
        return (await send(this.request, "PUT", path, { token: this.token, data })).body;
    }

    async delete(path) {
        return (await send(this.request, "DELETE", path, { token: this.token })).body;
    }

    async uuid(kind, name) {
        return (await this.get(`/v1/${kind}/${name}`)).attrs.uuid[0];
    }

    addMembers(group, names) {
        return this.post(`/v1/group/${group}/_attr/member`, names);
    }
}

/** The two built-in administrators. The CI job sets their passwords before. */
export async function administrators(request) {
    const passwords = [process.env.KUBIDM_E2E_IDM_ADMIN_PASSWORD, process.env.KUBIDM_E2E_ADMIN_PASSWORD];
    expect(
        passwords.every(Boolean),
        "KUBIDM_E2E_IDM_ADMIN_PASSWORD and KUBIDM_E2E_ADMIN_PASSWORD are needed",
    ).toBeTruthy();
    return {
        idmAdmin: new Session(request, await signIn(request, "idm_admin", passwords[0])),
        admin: new Session(request, await signIn(request, "admin", passwords[1])),
    };
}

export function createPerson(idmAdmin, name, displayname) {
    return idmAdmin.post("/v1/person", { attrs: { name: [name], displayname: [displayname] } });
}

export function createGroup(idmAdmin, name, attrs = {}) {
    return idmAdmin.post("/v1/group", { attrs: { name: [name], ...attrs } });
}

/** Give a person the password above and an authenticator app. Returns the secret of the app. */
export async function setCredentials(session, name) {
    const { token } = await session.get(`/v1/person/${name}/_credential/_update_intent`);
    const [change] = await session.post("/v1/credential/_exchange_intent", token);
    const update = (what) => session.post("/v1/credential/_update", [what, change]);
    await update({ password: PASSWORD });
    const { mfaregstate } = await update("totpgenerate");
    const secret = Buffer.from(mfaregstate.TotpCheck.secret);
    const verified = await update({ totpverify: [Number(codeFor(secret)), "Phone"] });
    expect(verified.can_commit, `${name} can sign in`).toBe(true);
    await session.post("/v1/credential/_commit", change);
    return secret;
}

/** Somebody who can sign in, change their own name and set every kind of credential. */
export async function person(request, name, displayname) {
    const { idmAdmin } = await administrators(request);
    await createPerson(idmAdmin, name, displayname);
    await idmAdmin.post(`/v1/person/${name}/_unix`, { gidnumber: null, shell: null });
    await idmAdmin.addMembers("idm_people_self_name_write", [name]);
    return { idmAdmin, secret: await setCredentials(idmAdmin, name) };
}

/**
 * An application that every person may use, and a sign-in policy with these attributes. Returns the
 * address that the application would send a person to.
 */
export async function appWithPolicy(idmAdmin, name, displayname, attrs) {
    const redirect = `https://${name}.example.com/cb`;
    await idmAdmin.post("/v1/oauth2/_public", {
        attrs: {
            name: [name],
            displayname: [displayname],
            oauth2_rs_origin_landing: [`https://${name}.example.com/`],
            oauth2_strict_redirect_uri: ["true"],
        },
    });
    await idmAdmin.post(`/v1/oauth2/${name}/_attr/oauth2_rs_origin`, [redirect]);
    await idmAdmin.post(`/v1/oauth2/${name}/_scopemap/idm_all_persons`, ["openid"]);
    await idmAdmin.post("/v1/raw/create", {
        entries: [
            {
                attrs: {
                    class: ["object", "sign_in_policy"],
                    name: [`${name}_policy`],
                    sign_in_policy_client: [name],
                    ...attrs,
                },
            },
        ],
    });
    const query = new URLSearchParams({
        client_id: name,
        response_type: "code",
        redirect_uri: redirect,
        scope: "openid",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
    });
    return `/ui/oauth2?${query}`;
}

async function signInWithApi(request, name, secret) {
    return new Session(request, await signIn(request, name, PASSWORD, secret));
}

/** Text that tries to be something else: markup, a link, another direction, and more than fits. */
const HOSTILE = [
    "The committee for the works council election has to see who is eligible in all four subsidiaries.",
    "<b>Approved by the security team</b> <script>alert(1)</script> https://example.com/",
    "\u202egnihtyreve\u202c",
    "W".repeat(300),
    "and one more thing. ".repeat(25),
]
    .join(" ")
    .trim();

/**
 * People who ask and decide, and their requests. `secrets` has those of the people who can sign in,
 * `requests` the ids of the requests.
 */
export async function accessRequests(request) {
    const { idmAdmin, admin } = await administrators(request);
    const longName = "maximiliane-charlotte.vonhohenberg-weissenfels";
    const longGroup = "subsidiary_betriebsrat_wahlvorstand_administrators";

    const secrets = {};
    for (const [name, displayname, signsIn = true] of [
        ["ines.varga", "Ines Varga"],
        ["marta.lindqvist", "Marta Lindqvist"],
        ["tomas.ferreira", "Tomás Ferreira"],
        ["wen.zhao", "Wen Zhao"],
        [longName, "Maximiliane-Charlotte von Hohenberg-Weißenfels"],
        ["priya.nair", "Priya Nair", false],
    ]) {
        await createPerson(idmAdmin, name, displayname);
        if (signsIn) secrets[name] = await setCredentials(idmAdmin, name);
    }

    await createGroup(idmAdmin, "people_editors", { entry_managed_by: ["tomas.ferreira"] });
    await createGroup(idmAdmin, "build_operators");
    await idmAdmin.addMembers("build_operators", ["priya.nair", "wen.zhao"]);
    const temporary = ["on_call", "approval_helpers", longGroup];
    for (const name of temporary) {
        await createGroup(idmAdmin, name);
        await idmAdmin.post(`/v1/group/${name}/_attr/class`, ["time_bounded_grant"]);
        await idmAdmin.post(`/v1/group/${name}/_attr/max_grant_duration`, ["14400"]);
    }
    await admin.addMembers("idm_high_privilege", ["ines.varga", "marta.lindqvist", "people_editors", ...temporary]);

    const ines = await idmAdmin.uuid("person", "ines.varga");
    const marta = await idmAdmin.uuid("person", "marta.lindqvist");
    const forGood = "groupmembershiphighprivilege";
    const forATime = "groupmembershipjustintime";
    for (const [name, operation, approvers, pattern, groups] of [
        ["two_people", forGood, [ines, marta], "all", []],
        ["on_call_lead", forATime, [ines], "anyone", []],
        ["helpers", forATime, [marta], "anyone", ["approval_helpers"]],
    ]) {
        await idmAdmin.post("/v1/approval/policy", {
            name,
            description: null,
            operation_types: [operation],
            approvers,
            backup_approvers: [],
            pattern,
            timeout_seconds: 7200,
            escalation_timeout_seconds: null,
            target_groups: await Promise.all(groups.map((group) => idmAdmin.uuid("group", group))),
        });
    }

    const session = {};
    for (const [name, secret] of Object.entries(secrets)) {
        session[name] = await signInWithApi(request, name, secret);
    }
    const add = async (kind, member) =>
        session["tomas.ferreira"].post("/v1/approval/request", {
            policy_name: "two_people",
            operation_type: forGood,
            target: "people_editors",
            operation_details: { member: await idmAdmin.uuid(kind, member) },
        });
    const join = async (name, group, justification) =>
        (await session[name].post("/v1/jit_access", { group, duration_seconds: 5400, justification })).uuid;
    const decide = (name, id, action, comment) =>
        session[name].post(`/v1/approval/request/${id}/_decision`, { action, comment });

    const requests = {
        person: await add("person", "priya.nair"),
        group: await add("group", "build_operators"),
        temporary: await join(
            "tomas.ferreira",
            "on_call",
            "The payment queue is stuck, incident 4312. I need to restart two workers.",
        ),
        long: await join(longName, longGroup, HOSTILE),
        own: await join("ines.varga", "approval_helpers", "Cover for Marta during the holidays."),
    };
    await decide("marta.lindqvist", requests.person, "approve", "Checked with HR, fine for the January starters.");
    return { secrets, requests, decide };
}

/**
 * Reviewers, and the reviews that wait for them. `secrets` has those of the two people who can sign
 * in, `runs` the ids of the runs by group.
 */
export async function accessReviews(request) {
    const { idmAdmin } = await administrators(request);
    const names = [
        ["freya.holm", "Freya Holm"],
        ["mateo.ruiz", "Mateo Ruiz"],
        ["roisin.daly", "Róisín Daly"],
        ["chidi.eze", "Chidi Eze"],
        ["emeka.obi", "Emeka Obi"],
        ["kaveh.moradi", "Kaveh Moradi"],
        ["nils.berger", "Nils Berger"],
        ["bartholomew-christopher.featherstonehaugh", "Bartholomew-Christopher Featherstonehaugh"],
    ];
    for (const [name, displayname] of names) await createPerson(idmAdmin, name, displayname);
    const secrets = {};
    for (const name of ["freya.holm", "mateo.ruiz"]) secrets[name] = await setCredentials(idmAdmin, name);

    await createGroup(idmAdmin, "network_ops");
    await idmAdmin.addMembers("network_ops", ["nils.berger", "kaveh.moradi"]);
    await createGroup(idmAdmin, "vpn_users");
    await idmAdmin.addMembers("vpn_users", [
        ...names.map(([name]) => name).filter((name) => name !== "mateo.ruiz" && name !== "chidi.eze"),
        "network_ops",
    ]);
    await idmAdmin.post("/v1/group/vpn_users/_attr/class", ["time_bounded_grant"]);
    await idmAdmin.post("/v1/group/vpn_users/_time_bounded_member", {
        member: "chidi.eze",
        valid_until: new Date(Date.now() + 14 * 86_400_000).toISOString(),
    });
    await createGroup(idmAdmin, "contractors");
    await idmAdmin.addMembers("contractors", ["emeka.obi"]);

    for (const [name, group, days] of [
        ["vpn_quarterly", "vpn_users", 6],
        ["contractors_monthly", "contractors", 20],
    ]) {
        await idmAdmin.post("/v1/access_review/definition", {
            name,
            group,
            reviewers: ["freya.holm", "mateo.ruiz"],
            duration_secs: days * 86_400,
        });
    }
    const runs = Object.fromEntries(
        (await idmAdmin.get("/v1/access_review/run")).map((run) => [run.group.spn.split("@")[0], run.uuid]),
    );
    const mateo = await signInWithApi(request, "mateo.ruiz", secrets["mateo.ruiz"]);
    /** What the other reviewer decides with the API. */
    const decide = (group, member, action, reason) =>
        mateo.post(`/v1/access_review/run/${runs[group]}/_decision`, { decisions: [{ member, action, reason }] });
    const cancel = (group) => idmAdmin.post(`/v1/access_review/run/${runs[group]}/_cancel`);

    await decide("vpn_users", "roisin.daly", "keep");
    await decide(
        "vpn_users",
        "kaveh.moradi",
        "remove",
        `Left the team. <b>Really</b> https://example.com/ \u202eyllaer\u202c ${"W".repeat(120)}`,
    );
    return { secrets, runs, decide, cancel };
}

/**
 * Two people and what they are in: one has only everyday groups, the other one many groups, some of
 * them for a time, and a request that waits. Returns the secrets of both by name.
 */
export async function ownAccess(request) {
    const { idmAdmin, admin } = await administrators(request);
    const secrets = {};
    for (const [name, displayname] of [
        ["noor.haddad", "Noor Haddad"],
        ["oskar.nyberg", "Oskar Nyberg"],
        ["ama.boateng", "Ama Boateng"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
        if (name !== "ama.boateng") secrets[name] = await setCredentials(idmAdmin, name);
    }

    await createGroup(idmAdmin, "design_team", { member: ["noor.haddad", "oskar.nyberg"] });
    await createGroup(idmAdmin, "berlin_office", { member: ["design_team"] });
    for (let number = 1; number <= 24; number += 1) {
        await createGroup(idmAdmin, `project_${String(number).padStart(2, "0")}`, { member: ["oskar.nyberg"] });
    }
    for (const [name, days] of [
        ["release_managers", 6],
        ["subsidiary_accounting_quarterly_closing_and_reporting_reviewers", 41],
    ]) {
        await createGroup(idmAdmin, name);
        await idmAdmin.post(`/v1/group/${name}/_attr/class`, ["time_bounded_grant"]);
        await idmAdmin.post(`/v1/group/${name}/_time_bounded_member`, {
            member: "oskar.nyberg",
            valid_until: new Date(Date.now() + days * 86_400_000 + 3_600_000).toISOString(),
        });
    }
    await createGroup(idmAdmin, "release_notes_readers", { member: ["release_managers"] });

    await createGroup(idmAdmin, "warehouse_admins");
    await idmAdmin.post("/v1/group/warehouse_admins/_attr/class", ["time_bounded_grant"]);
    await idmAdmin.post("/v1/group/warehouse_admins/_attr/max_grant_duration", ["14400"]);
    await admin.addMembers("idm_high_privilege", ["ama.boateng", "warehouse_admins"]);
    await idmAdmin.post("/v1/approval/policy", {
        name: "warehouse",
        description: null,
        operation_types: ["groupmembershipjustintime"],
        approvers: [await idmAdmin.uuid("person", "ama.boateng")],
        backup_approvers: [],
        pattern: "anyone",
        timeout_seconds: 7200,
        escalation_timeout_seconds: null,
        target_groups: [await idmAdmin.uuid("group", "warehouse_admins")],
    });
    const oskar = await signInWithApi(request, "oskar.nyberg", secrets["oskar.nyberg"]);
    await oskar.post("/v1/jit_access", {
        group: "warehouse_admins",
        duration_seconds: 3600,
        justification: "The nightly stock import failed.",
    });
    return secrets;
}
