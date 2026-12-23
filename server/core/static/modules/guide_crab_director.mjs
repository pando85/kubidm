// The director of the crab: which entrance, in which variation, and how much of it. It knows nothing
// about the page: it gets the situation, and asks `fits` whether an entrance has a free place. The
// clock, the dice and the memory come from outside, so tests can run it without a browser.

export const ENTRANCES = Object.freeze({
    // It looks over the edge of the card that it explains.
    peek: ["claws-right", "claws-left", "one-eye-right", "one-eye-left", "eyes-right", "eyes-left", "edge"],
    // It jumps up where something happened.
    pop: ["leap", "close", "flip", "hops", "arc"],
    // It walks in, for a change of scene.
    walk: ["brisk-right", "brisk-left", "look-right", "look-left", "tiptoe-right", "tiptoe-left"],
});
export const LANDINGS = Object.freeze(["plain", "wobble", "deep"]);
export const CHEERS = Object.freeze(["stars", "clap", "spin", "pump"]);
/** The rare moments, and the entrance that each belongs to. The last one is about leaving. */
export const RARE = Object.freeze({ "wrong-side": "peek", slip: "pop", overshoot: "walk", hat: "" });
/** The situation chooses the entrance. If it has no free place, the next one in the row is tried. */
export const ORDER = Object.freeze({
    explain: ["peek", "pop", "walk"],
    happened: ["pop", "walk", "peek"],
    scene: ["walk", "pop", "peek"],
});

const HOUR = 60 * 60 * 1000;
/** After so long, the next visit is a change of scene. */
const AWHILE = 14 * 24 * HOUR;
/** Somebody who sent it away twice has their peace for so long. */
const PEACE = 8 * HOUR;

const isRecord = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const number = (value, or) => (Number.isFinite(value) && value >= 0 ? value : or);

export class Director {
    /** `storage` like localStorage, or null. It may throw: then the memory ends with the page. */
    constructor({ key, storage = null, random = Math.random, now = Date.now }) {
        Object.assign(this, { key, storage, random, now });
        this.memory = this.load();
    }

    /** What is stored can be from another version, or changed by hand. Only what makes sense counts. */
    load() {
        let kept = null;
        try {
            kept = JSON.parse(this.storage.getItem(this.key));
        } catch {
            // Nothing is kept, or it can't be read.
        }
        kept = isRecord(kept) ? kept : {};
        const bags = {};
        for (const [name, bag] of Object.entries(isRecord(kept.bags) ? kept.bags : {})) {
            if (Array.isArray(bag)) bags[name] = bag;
        }
        const seen = {};
        for (const [tip, times] of Object.entries(isRecord(kept.seen) ? kept.seen : {})) seen[tip] = number(times, 0);
        return {
            visit: number(kept.visit, 0),
            at: number(kept.at, 0),
            away: number(kept.away, 0),
            awayAt: number(kept.awayAt, 0),
            calm: number(kept.calm, 6 + this.dice(4)),
            bags,
            last: isRecord(kept.last) ? kept.last : {},
            seen,
        };
    }

    save() {
        try {
            this.storage.setItem(this.key, JSON.stringify(this.memory));
        } catch {
            // Then it only remembers while the page is open.
        }
    }

    /** A page was opened. */
    arrive() {
        const { memory } = this;
        const now = this.now();
        this.wasAway = memory.visit > 0 && now - memory.at > AWHILE;
        memory.visit += 1;
        memory.at = now;
        this.save();
    }

    /** The first visit, and the first after a while, are a change of scene. */
    situation(why) {
        return why === "explain" && (this.memory.visit <= 1 || this.wasAway) ? "scene" : why;
    }

    /** Somebody sent it away, without having read the message. */
    sentAway() {
        const { memory } = this;
        memory.away = this.wantsPeace() || this.now() - memory.awayAt > PEACE ? 1 : memory.away + 1;
        memory.awayAt = this.now();
        this.save();
    }

    wantsPeace() {
        return this.memory.away >= 2 && this.now() - this.memory.awayAt <= PEACE;
    }

    forgive() {
        this.memory.away = 0;
        this.save();
    }

    dice(sides) {
        return Math.floor(this.random() * sides);
    }

    shuffle(list) {
        for (let i = list.length - 1; i > 0; i--) {
            const j = this.dice(i + 1);
            [list[i], list[j]] = [list[j], list[i]];
        }
        return list;
    }

    /**
     * A shuffled bag: everything that fits comes once before anything comes again, and nothing comes
     * twice in a row, also when a new bag starts. What has no room stays in the bag for later. If only
     * one thing has room it does repeat: better than covering something.
     */
    draw(name, all, fits = () => true) {
        const { bags, last } = this.memory;
        const left = (bags[name] || []).filter((one) => all.includes(one));
        let taken = left.find((one) => one !== last[name] && fits(one));
        if (taken) {
            bags[name] = left.filter((one) => one !== taken);
        } else {
            const more = this.shuffle(all.filter((one) => !left.includes(one) && one !== last[name]));
            taken = more.find(fits);
            if (taken) {
                const waits = all.includes(last[name]) && !left.includes(last[name]) ? [last[name]] : [];
                bags[name] = [...left, ...more.filter((one) => one !== taken), ...waits];
            } else if (all.includes(last[name]) && fits(last[name])) {
                taken = last[name];
            }
        }
        if (taken) last[name] = taken;
        return taken || null;
    }

    /** The more often somebody has seen a message, the smaller the entrance. */
    amount(tip, again = false) {
        const times = (this.memory.seen[tip] || 0) - (again ? 1 : 0);
        return ["full", "full", "short", "title"][times] || "corner";
    }

    /** It could not come, so the message only waits. That counts as seen too. */
    noticed(tip) {
        this.memory.seen[tip] = (this.memory.seen[tip] || 0) + 1;
        this.save();
    }

    /**
     * What happens now, or null if nothing has a free place. `fits(entrance, variation)` puts the crab
     * there and says whether that is free.
     *
     * `why`: explain, happened, scene or warning. `task`: somebody is in the middle of something.
     * `calls`: how many short calls there are. `again`: the same arrival, asked once more with less
     * strict places, so it does not count twice.
     */
    choose({ tip, why, task = false, cheer = false, calls = 0, again = false }, fits) {
        // When it is serious it is always the same: the first of these that has room, and it only fades in.
        if (why === "warning") {
            const entrance = ["peek", "pop"].find((name) => fits(name, ENTRANCES[name][0]));
            return entrance
                ? { entrance, variation: ENTRANCES[entrance][0], amount: "full", rare: "", serious: true }
                : null;
        }
        const amount = this.amount(tip, again);
        if (!again) this.noticed(tip);
        const order = ORDER[why] || ORDER.explain;
        if (amount === "title" || amount === "corner") return { entrance: order[0], amount, rare: "" };

        let entrance = "";
        let variation = null;
        for (entrance of order) {
            variation = this.draw(entrance, ENTRANCES[entrance], (one) => fits(entrance, one));
            if (variation) break;
        }
        if (!variation) return null;

        let rare = null;
        // A counter, and not a chance: so nobody gets two in a row, and everybody gets one.
        if (amount === "full" && --this.memory.calm <= 0 && this.memory.visit > 1 && !task) {
            rare = this.draw(
                "rare",
                Object.keys(RARE),
                (one) => (!RARE[one] || RARE[one] === entrance) && !(one === "wrong-side" && variation === "edge"),
            );
            if (rare) this.memory.calm = 8 + this.dice(5);
        }
        const plan = { entrance, variation, amount, rare: rare || "" };
        if (entrance === "pop" && amount === "full") {
            plan.landing = rare === "slip" ? "slip" : this.draw("landing", LANDINGS);
        }
        if (cheer) {
            // Behind the edge of a card or on its feet after a walk there is only room for the hops.
            plan.cheer = entrance === "pop" ? this.draw("cheer", CHEERS) : CHEERS[0];
            if (calls) {
                const all = Array.from({ length: calls }, (_, at) => String(at));
                plan.call = Number(this.draw("call", all));
            }
        }
        this.save();
        return plan;
    }
}
