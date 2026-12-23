import assert from "node:assert/strict";
import test from "node:test";
import { CHEERS, Director, ENTRANCES, LANDINGS, ORDER, RARE } from "../../static/modules/guide_crab_director.mjs";

const DAY = 24 * 60 * 60 * 1000;
const anywhere = () => true;

/** The same dice in every run. */
function dice(seed) {
    let state = seed;
    return () => {
        state = (state * 1664525 + 1013904223) % 4294967296;
        return state / 4294967296;
    };
}

function shelf(content = {}) {
    const kept = new Map(Object.entries(content));
    return { kept, getItem: (key) => kept.get(key) ?? null, setItem: (key, value) => kept.set(key, value) };
}

function director({ seed = 1, storage = shelf(), clock = { now: 1000 * DAY } } = {}) {
    return new Director({ key: "crab", storage, random: dice(seed), now: () => clock.now });
}

test("never the same entrance twice in a row, and everything comes", () => {
    const rare = {};
    let arrivals = 0;
    for (let seed = 1; seed <= 100; seed++) {
        const one = director({ seed });
        const came = new Set();
        let last = "";
        for (let visit = 1; visit <= 60; visit++) {
            one.arrive();
            const why = ["explain", "happened", "scene"][visit % 3];
            const task = visit % 6 === 2;
            const plan = one.choose({ tip: `tip-${visit}`, why, task }, anywhere);
            const now = `${plan.entrance} ${plan.variation}`;
            assert.equal(plan.entrance, ORDER[why][0]);
            assert.notEqual(now, last);
            assert.equal(plan.amount, "full");
            if (plan.rare) {
                assert.ok(visit > 1 && !task, "a rare moment on the first visit or during a task");
                assert.ok(!RARE[plan.rare] || RARE[plan.rare] === plan.entrance);
                assert.ok(!(plan.rare === "wrong-side" && plan.variation === "edge"));
                rare[plan.rare] = (rare[plan.rare] ?? 0) + 1;
            }
            last = now;
            came.add(now);
            arrivals += 1;
        }
        const all = Object.values(ENTRANCES).reduce((sum, variations) => sum + variations.length, 0);
        assert.equal(came.size, all);
    }
    assert.deepEqual(Object.keys(rare).sort(), Object.keys(RARE).sort());
    const share = Object.values(rare).reduce((sum, times) => sum + times, 0) / arrivals;
    assert.ok(share > 0.05 && share < 0.13, `${(share * 100).toFixed(1)} % of the entrances are rare`);
});

test("a bag gives everything once before anything comes again", () => {
    const one = director();
    const all = ["a", "b", "c", "d"];
    let last = "";
    for (let round = 0; round < 50; round++) {
        const drawn = all.map(() => one.draw("bag", all));
        assert.deepEqual([...drawn].sort(), all);
        assert.notEqual(drawn[0], last);
        last = drawn.at(-1);
    }
});

test("what has no room stays in the bag, and a repeat is better than nothing", () => {
    const one = director();
    const all = ["a", "b", "c"];
    for (let i = 0; i < 4; i++)
        assert.equal(
            one.draw("bag", all, (it) => it === "b"),
            "b",
        );
    assert.equal(
        one.draw("bag", all, () => false),
        null,
    );
    assert.deepEqual([one.draw("bag", all), one.draw("bag", all)].sort(), ["a", "c"]);
});

test("the next entrance is tried when one has no place", () => {
    const one = director();
    const asked = [];
    const plan = one.choose({ tip: "tip", why: "explain" }, (entrance, variation) => {
        asked.push(entrance);
        assert.ok(ENTRANCES[entrance].includes(variation));
        return entrance === "walk";
    });
    assert.equal(plan.entrance, "walk");
    assert.deepEqual([...new Set(asked)], ORDER.explain);
    assert.equal(
        one.choose({ tip: "tip", why: "explain" }, () => false),
        null,
    );
});

test("it gets quieter with each time that a message was seen, and new ones start in full", () => {
    const one = director();
    const amounts = Array.from({ length: 6 }, () => {
        one.arrive();
        return one.choose({ tip: "known", why: "explain" }, anywhere).amount;
    });
    assert.deepEqual(amounts, ["full", "full", "short", "title", "corner", "corner"]);
    assert.equal(one.choose({ tip: "new", why: "explain" }, anywhere).amount, "full");
});

test("to ask again for the same arrival does not count twice", () => {
    const one = director();
    assert.equal(
        one.choose({ tip: "tip", why: "scene" }, () => false),
        null,
    );
    assert.equal(one.choose({ tip: "tip", why: "scene", again: true }, anywhere).amount, "full");
    assert.equal(one.memory.seen.tip, 1);
});

test("a warning is always the same, calm, and never rare or happy", () => {
    const one = director();
    one.memory.calm = 0;
    for (let i = 0; i < 12; i++) {
        one.arrive();
        const plan = one.choose({ tip: "bad", why: "warning", cheer: true, calls: 5 }, anywhere);
        assert.deepEqual(plan, {
            entrance: "peek",
            variation: "claws-right",
            amount: "full",
            rare: "",
            serious: true,
        });
    }
    const plan = one.choose({ tip: "bad", why: "warning" }, (entrance) => entrance === "pop");
    assert.equal(plan.entrance, "pop");
    assert.equal(
        one.choose({ tip: "bad", why: "warning" }, () => false),
        null,
    );
});

test("good news has a cheer and a call, different each time", () => {
    const one = director();
    let last = {};
    const calls = new Set();
    const cheers = new Set();
    for (let i = 0; i < 20; i++) {
        one.arrive();
        const plan = one.choose({ tip: `tip-${i}`, why: "happened", cheer: true, calls: 5 }, anywhere);
        assert.ok(CHEERS.includes(plan.cheer));
        assert.ok([...LANDINGS, "slip"].includes(plan.landing));
        assert.ok(Number.isInteger(plan.call) && plan.call >= 0 && plan.call < 5);
        assert.notEqual(plan.call, last.call);
        assert.notEqual(plan.cheer, last.cheer);
        calls.add(plan.call);
        cheers.add(plan.cheer);
        last = plan;
    }
    assert.equal(calls.size, 5);
    assert.equal(cheers.size, CHEERS.length);
    assert.equal(one.choose({ tip: "x", why: "happened" }, anywhere).cheer, undefined);
});

test("the first visit, and the first after a while, are a change of scene", () => {
    const clock = { now: 1000 * DAY };
    const storage = shelf();
    const visit = () => {
        const one = director({ storage, clock });
        one.arrive();
        return one;
    };
    assert.equal(visit().situation("explain"), "scene");
    clock.now += DAY;
    assert.equal(visit().situation("explain"), "explain");
    clock.now += 15 * DAY;
    const back = visit();
    assert.equal(back.situation("explain"), "scene");
    assert.equal(back.situation("happened"), "happened");
    assert.equal(back.situation("warning"), "warning");
    clock.now += DAY;
    assert.equal(visit().situation("explain"), "explain");
});

test("sent away twice, it leaves people in peace for a while", () => {
    const clock = { now: 1000 * DAY };
    const storage = shelf();
    const one = director({ storage, clock });
    one.sentAway();
    assert.equal(one.wantsPeace(), false);
    one.sentAway();
    assert.equal(one.wantsPeace(), true);
    // Also on the next page.
    assert.equal(director({ storage, clock }).wantsPeace(), true);
    clock.now += DAY / 2;
    assert.equal(one.wantsPeace(), false);
    one.sentAway();
    assert.equal(one.wantsPeace(), false, "that was a new start");
    one.sentAway();
    one.forgive();
    assert.equal(one.wantsPeace(), false);
});

test("it remembers in the browser, and goes on without that", () => {
    const storage = shelf();
    director({ storage }).choose({ tip: "tip", why: "explain" }, anywhere);
    assert.equal(director({ storage }).amount("tip"), "full");
    assert.equal(director({ storage }).memory.seen.tip, 1);

    const broken = {
        getItem() {
            throw new Error("not allowed");
        },
        setItem() {
            throw new Error("full");
        },
    };
    for (const nothing of [broken, null]) {
        const one = director({ storage: nothing });
        one.arrive();
        for (const amount of ["full", "full", "short"]) {
            assert.equal(one.choose({ tip: "tip", why: "explain" }, anywhere).amount, amount);
        }
    }
});

test("nonsense in the memory does no harm", () => {
    for (const content of [
        "",
        "{",
        "null",
        "7",
        "[]",
        '{"bags":null,"seen":[],"last":"x","visit":"many","calm":null}',
        '{"bags":{"peek":"all","pop":[1,null,"gone"]},"seen":{"tip":"often"},"last":{"pop":7},"visit":-3}',
    ]) {
        const one = director({ storage: shelf({ crab: content }) });
        one.arrive();
        for (const why of Object.keys(ORDER)) {
            const plan = one.choose({ tip: `tip-${why}`, why, cheer: true, calls: 5 }, anywhere);
            assert.ok(ENTRANCES[plan.entrance].includes(plan.variation), content);
        }
    }
});
