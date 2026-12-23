// The crab itself: poses, gestures and where it looks. It knows nothing about the page. Its parts are
// in templates/guide/crab.html, one picture cut up. A pose turns parts, and a gesture animates them on
// top of that. Every gesture ends, and ends at the pose. Only transform and opacity ever move.

const calm = globalThis.matchMedia?.("(prefers-reduced-motion: reduce)");
export const lessMotion = () => Boolean(calm?.matches);
export const clamp = (value, low, high) => Math.min(high, Math.max(low, value));

export const SOFT = "cubic-bezier(.3,0,.3,1)";
export const UP = "cubic-bezier(.15,.7,.4,1)";
export const DOWN = "cubic-bezier(.6,0,.85,.5)";

/**
 * Time that can be called off. Nothing ever waits for an animation to say that it is over: one that
 * was cancelled, or a page in the background, would never say it. What is called off does not go on.
 */
export class Pauses {
    constructor() {
        this.timers = new Set();
    }

    wait(ms) {
        return new Promise((done) => {
            this.later(ms, done);
        });
    }

    later(ms, what) {
        const timer = setTimeout(() => {
            this.timers.delete(timer);
            what();
        }, ms);
        this.timers.add(timer);
    }

    stop() {
        for (const timer of this.timers) clearTimeout(timer);
        this.timers.clear();
    }
}

/** Everything that was set in motion since the last `halt`. */
const moving = new Set();

export function animate(element, frames, options) {
    const animation = element.animate(frames, options);
    moving.add(animation);
    return animation;
}

/** Rows of [time in ms, transform, easing to the next row, opacity]. */
export function move(element, rows, options = {}) {
    if (lessMotion() || !element) return null;
    const total = rows[rows.length - 1][0];
    const frames = rows.map(([time, transform, easing = SOFT, opacity]) => {
        const frame = { offset: time / total, transform, easing };
        if (opacity !== undefined) frame.opacity = opacity;
        return frame;
    });
    return animate(element, frames, { duration: total, ...options });
}

/**
 * Ends what moves in an element, but not the transitions between poses. The browser does not name the
 * animations of an element that htmx took off the page, and they would go on when it comes back.
 */
export function halt(element) {
    for (const animation of moving) {
        if (!element.contains(animation.effect.target)) continue;
        animation.cancel();
        moving.delete(animation);
    }
}

const PARTS = ["all", "arm-l", "arm-r", "claw-l", "claw-r", "eye-l", "eye-r", "tail", "brow-l", "brow-r"];
const SIDES = [
    ["l", 1],
    ["r", -1],
];

export class Crab {
    /** `element`: the parts, from the template. */
    constructor(element) {
        this.element = element;
        this.stars = element.querySelectorAll(".star");
        this.pauses = new Pauses();
    }

    wait(ms) {
        return this.pauses.wait(ms);
    }

    part(name) {
        return this.element.querySelector(`.${name}`);
    }

    face(name) {
        this.element.classList.remove("is-happy", "is-open", "is-sad");
        if (name === "happy") this.element.classList.add("is-happy", "is-open");
        else if (name) this.element.classList.add(`is-${name}`);
    }

    /** Degrees by part. A part that is not named goes back to rest. */
    pose(turns = {}) {
        for (const name of PARTS) {
            const part = this.part(name);
            if (part) part.style.rotate = turns[name] ? `${turns[name]}deg` : "";
        }
    }

    /**
     * Where the pupils go: -1 to 1. The picture already looks a little down and to the right, so there
     * is less room there.
     */
    look(x = 0, y = 0) {
        const across = x < 0 ? x * 5 : x;
        const down = y < 0 ? y * 4.5 : y;
        const where = `${((across / 277) * 100).toFixed(2)}% ${((down / 179) * 100).toFixed(2)}%`;
        for (const pupil of this.element.querySelectorAll(".pupil")) pupil.style.translate = x || y ? where : "";
    }

    /** Ends every gesture. What it would have done next does not happen. */
    stop() {
        this.pauses.stop();
        halt(this.element);
    }

    still() {
        this.stop();
        this.face();
        this.pose();
        this.look();
    }

    blink() {
        for (const lid of this.element.querySelectorAll(".lid")) {
            move(lid, [
                [0, "none", "linear"],
                [45, "translateY(15.7%)"],
                [115, "translateY(15.7%)", "linear"],
                [190, "none"],
            ]);
        }
    }

    /** A few blinks at uneven times, and then it is still. */
    async blinkSometimes(times = [2600, 3900, 5200]) {
        for (const time of times) {
            await this.wait(time);
            this.blink();
        }
    }

    /** It is surprised. */
    raiseBrows() {
        for (const [side] of SIDES) {
            move(this.part(`brow-${side}`), [
                [0, "none"],
                [90, "translateY(-4%)"],
                [420, "translateY(-4%)"],
                [520, "none"],
            ]);
        }
    }

    async wave(times = 2) {
        if (lessMotion()) return;
        const beat = 230;
        const claw = [[0, "none"]];
        for (let i = 0; i < times; i++) {
            claw.push([180 + i * beat, "rotate(-54deg)"], [180 + (i + 0.5) * beat, "rotate(6deg)"]);
        }
        const end = 180 + times * beat;
        claw.push([end, "rotate(-40deg)"], [end + 260, "none"]);
        this.element.classList.add("is-open");
        move(this.part("arm-l"), [
            [0, "none"],
            [180, "rotate(36deg)", "linear"],
            [end, "rotate(36deg)"],
            [end + 260, "none"],
        ]);
        move(this.part("claw-l"), claw);
        move(this.part("all"), [
            [0, "none"],
            [200, "rotate(3deg)", "linear"],
            [end, "rotate(3deg)"],
            [end + 260, "none"],
        ]);
        move(this.part("tail"), [
            [0, "none"],
            [200, "rotate(-7deg)"],
            [420, "rotate(4deg)"],
            [end, "rotate(-3deg)"],
            [end + 260, "none"],
        ]);
        await this.wait(end + 260);
        if (!this.element.classList.contains("is-happy")) this.element.classList.remove("is-open");
    }

    /** The weight on landing. Eyes and scarf follow a little later than the body. */
    land(weight = 1) {
        const k = weight;
        move(this.part("all"), [
            [0, `scale(${1 + 0.08 * k},${1 - 0.12 * k})`],
            [120, `scale(${1 - 0.03 * k},${1 + 0.04 * k})`],
            [260, "none"],
        ]);
        for (const [side, sign] of SIDES) {
            move(this.part(`eye-${side}`), [
                [0, "none"],
                [70, `scaleY(${1 - 0.1 * k})`],
                [190, `scaleY(${1 + 0.05 * k})`],
                [320, "none"],
            ]);
            move(this.part(`arm-${side}`), [
                [0, `rotate(${18 * sign}deg)`],
                [120, `rotate(${-10 * sign * k}deg)`],
                [320, "none"],
            ]);
        }
        move(this.part("tail"), [
            [0, "rotate(-12deg)"],
            [130, `rotate(${11 * k}deg)`],
            [280, "rotate(-4deg)"],
            [420, "none"],
        ]);
    }

    /** Limbs in the air, for `ms`. */
    air(ms, strength = 1) {
        for (const [name, degrees] of [
            ["leg-l1", 11],
            ["leg-l2", 8],
            ["leg-r1", -11],
            ["leg-r2", -8],
            ["arm-l", 24],
            ["arm-r", -24],
            ["claw-l", -10],
            ["claw-r", 10],
        ]) {
            move(this.part(name), [
                [0, "none", UP],
                [ms * 0.45, `rotate(${degrees * strength}deg)`, DOWN],
                [ms, "none"],
            ]);
        }
        move(this.part("tail"), [
            [0, "none"],
            [ms * 0.35, "rotate(9deg)"],
            [ms * 0.8, "rotate(-15deg)"],
            [ms, "rotate(-12deg)"],
        ]);
        move(this.part("all"), [
            [0, "scale(1.05,.9)"],
            [ms * 0.25, "scale(.96,1.05)"],
            [ms, "none"],
        ]);
    }

    sparkle() {
        this.stars.forEach((star, at) =>
            move(
                star,
                [
                    [0, "scale(.2)", UP, 0],
                    [160, "scale(1.15)", SOFT, 1],
                    [420, "scale(1)", SOFT, 1],
                    [700, "scale(.3) rotate(40deg)", SOFT, 0],
                ],
                { delay: 60 + at * 70 },
            ),
        );
    }

    /** One hop of a cheer. */
    async hop(jumper, height, full, turn = false) {
        const ms = 200 + height * 5;
        const [here, there] = turn ? ["scaleX(1)", "scaleX(-1)"] : ["", ""];
        this.air(ms, 1.2);
        move(jumper, [
            [0, `translateY(0) ${here}`, UP],
            [ms * 0.48, `translateY(${-height}%) ${there}`, DOWN],
            [ms, `translateY(0) ${here}`],
        ]);
        await this.wait(ms);
        this.land(height / full);
    }

    async clap() {
        const beat = 190;
        const end = 140 + 4.6 * beat;
        const beats = (out, back) =>
            [0, 1, 2, 3].flatMap((i) => [
                [140 + i * beat, out],
                [140 + (i + 0.5) * beat, back],
            ]);
        for (const [name, out, back] of [
            ["arm-", 30, 58],
            ["claw-", -22, 16],
        ]) {
            for (const [side, sign] of SIDES) {
                move(this.part(name + side), [
                    [0, "none"],
                    ...beats(`rotate(${out * sign}deg)`, `rotate(${back * sign}deg)`),
                    [end, "none"],
                ]);
            }
        }
        move(this.part("all"), [[0, "none"], ...beats("none", "translateY(-3%)"), [end, "none"]]);
        await this.wait(end);
    }

    async pump() {
        const beat = 250;
        const end = 150 + 4 * beat;
        for (const [side, sign, late] of [
            ["l", 1, 0],
            ["r", -1, 0.5],
        ]) {
            move(this.part(`arm-${side}`), [
                [0, "none"],
                [150, `rotate(${36 * sign}deg)`],
                ...[0, 1, 2].flatMap((i) => [
                    [150 + (i + late + 0.25) * beat, `rotate(${50 * sign}deg)`],
                    [150 + (i + late + 0.5) * beat, `rotate(${26 * sign}deg)`],
                ]),
                [end, "none"],
            ]);
            move(this.part(`claw-${side}`), [
                [0, "none"],
                [150, `rotate(${-26 * sign}deg)`],
                [150 + 3.4 * beat, `rotate(${-26 * sign}deg)`],
                [end, "none"],
            ]);
        }
        move(this.part("all"), [
            [0, "none"],
            ...[0, 1, 2].flatMap((i) => [
                [150 + i * beat, "rotate(-3deg)"],
                [150 + (i + 0.5) * beat, "rotate(3deg) translateY(-3%)"],
            ]),
            [end, "none"],
        ]);
        await this.wait(end);
    }

    /** Good news, in one of four ways. `jumper` is what leaves the ground. */
    async cheer(jumper = this.element, height = 34, kind = "stars") {
        this.face("happy");
        if (!lessMotion()) {
            this.sparkle();
            if (kind === "stars") {
                await this.hop(jumper, height, height);
                await this.hop(jumper, height * 0.5, height);
            }
            if (kind === "spin") {
                await this.hop(jumper, height * 1.15, height, true);
                await this.wait(160);
            }
            if (kind === "clap") await this.clap();
            if (kind === "pump") await this.pump();
        }
        await this.wait(800);
        this.face();
    }

    /** Lands on two legs, then on the others. */
    async wobble() {
        this.land(0.8);
        move(this.part("all"), [
            [0, "none"],
            [110, "rotate(-9deg)"],
            [290, "rotate(7deg)"],
            [440, "rotate(-4deg)"],
            [560, "none"],
        ]);
        for (const [side, sign] of SIDES) {
            move(this.part(`arm-${side}`), [
                [0, "none"],
                [110, `rotate(${26 * sign}deg)`],
                [440, `rotate(${16 * sign}deg)`],
                [600, "none"],
            ]);
        }
        await this.wait(420);
    }

    /** Rare: it slips on landing, gets up and straightens its scarf. */
    async slip() {
        for (const [leg, degrees] of [
            ["leg-l1", 22],
            ["leg-l2", 16],
            ["leg-r1", -20],
            ["leg-r2", -14],
        ]) {
            move(this.part(leg), [
                [0, "none"],
                [120, `rotate(${degrees}deg)`],
                [520, `rotate(${degrees * 0.7}deg)`],
                [760, "none"],
            ]);
        }
        move(this.part("all"), [
            [0, "none"],
            [140, "translate(-7%, 5%) rotate(-17deg)"],
            [230, "translate(-9%, 7%) rotate(-14deg)"],
            [560, "translate(-9%, 7%) rotate(-14deg)"],
            [780, "translate(-1%, -3%) rotate(3deg)"],
            [900, "none"],
        ]);
        for (const [side, sign] of SIDES) {
            move(this.part(`arm-${side}`), [
                [0, "none"],
                [140, `rotate(${40 * sign}deg)`],
                [520, `rotate(${30 * sign}deg)`],
                [820, "none"],
            ]);
            move(this.part(`brow-${side}`), [
                [0, "none"],
                [120, `translateY(-3%) rotate(${10 * sign}deg)`],
                [700, `translateY(-3%) rotate(${10 * sign}deg)`],
                [860, "none"],
            ]);
        }
        await this.wait(880);
        this.look(1, 1);
        move(this.part("arm-r"), [
            [0, "none"],
            [180, "rotate(16deg)"],
            [560, "rotate(16deg)"],
            [740, "none"],
        ]);
        move(this.part("claw-r"), [
            [0, "none"],
            [180, "rotate(58deg)"],
            [300, "rotate(44deg)"],
            [420, "rotate(60deg)"],
            [560, "rotate(46deg)"],
            [740, "none"],
        ]);
        move(this.part("tail"), [
            [0, "none"],
            [180, "none"],
            [300, "rotate(-13deg)"],
            [420, "rotate(9deg)"],
            [560, "rotate(-6deg)"],
            [720, "none"],
        ]);
        await this.wait(740);
        this.look();
    }

    /** Rare: it tips its claw like a hat before it goes. */
    async hat() {
        if (lessMotion()) return;
        this.face("happy");
        move(this.part("arm-l"), [
            [0, "none"],
            [240, "rotate(56deg)"],
            [420, "rotate(48deg)"],
            [640, "rotate(56deg)"],
            [900, "none"],
        ]);
        move(this.part("claw-l"), [
            [0, "none"],
            [240, "rotate(30deg)"],
            [420, "rotate(2deg)"],
            [640, "rotate(30deg)"],
            [900, "none"],
        ]);
        move(this.part("all"), [
            [0, "none"],
            [240, "none"],
            [420, "rotate(5deg) scale(1.02, .95)"],
            [640, "none"],
            [900, "none"],
        ]);
        for (const [side] of SIDES) {
            move(this.part(`eye-${side}`), [
                [0, "none"],
                [240, "none"],
                [420, "scaleY(.9)"],
                [640, "none"],
            ]);
        }
        await this.wait(900);
        this.face();
    }

    /** Sideways on its legs. Two and two in turn, like a crab. */
    scuttle(ms, direction = -1) {
        const steps = Math.max(2, Math.round(ms / 230));
        const run = { duration: ms / steps, iterations: steps };
        const step = (sign) => [
            [0, `rotate(${9 * sign}deg)`],
            [50, `rotate(0deg) translateY(${sign > 0 ? -2 : 0}%)`],
            [100, `rotate(${-9 * sign}deg)`],
            [150, `rotate(0deg) translateY(${sign < 0 ? -2 : 0}%)`],
            [200, `rotate(${9 * sign}deg)`],
        ];
        for (const leg of ["leg-l1", "leg-r2"]) move(this.part(leg), step(1), run);
        for (const leg of ["leg-l2", "leg-r1"]) move(this.part(leg), step(-1), run);
        const lean = (degrees, up = "") => `rotate(${degrees * direction}deg)${up}`;
        move(
            this.part("all"),
            [
                [0, lean(1.6)],
                [50, lean(2.6, " translateY(-1.6%)")],
                [100, lean(1.6)],
                [150, lean(0.6, " translateY(-1.6%)")],
                [200, lean(1.6)],
            ],
            run,
        );
        move(this.part("tail"), [
            [0, "none"],
            [ms * 0.15, "rotate(-10deg)"],
            [ms * 0.85, "rotate(-8deg)"],
            [ms, "none"],
        ]);
        for (const [side, sign] of SIDES) {
            move(this.part(`arm-${side}`), [
                [0, "none"],
                [Math.min(120, ms * 0.4), `rotate(${9 * sign}deg)`],
                [Math.max(ms - 100, ms * 0.6), `rotate(${9 * sign}deg)`],
                [ms, "none"],
            ]);
        }
    }

    /** Turns the nearer claw, the eyes and a little of the body to the middle of a rectangle. */
    pointAt(rect) {
        const me = this.element.getBoundingClientRect();
        const across = rect.left + rect.width / 2 - (me.left + me.width / 2);
        const down = rect.top + rect.height / 2 - (me.top + me.height * 0.45);
        const far = Math.hypot(across, down) || 1;
        const [side, sign] = SIDES[across <= 0 ? 0 : 1];
        // The claw stands upright in the picture. How far does it have to turn outwards?
        const turn = clamp((Math.atan2(down, Math.abs(across)) * 180) / Math.PI + 90, 12, 104);
        const arm = 20 - 0.45 * turn;
        this.pose({
            [`arm-${side}`]: sign * arm,
            [`claw-${side}`]: sign * (-turn - arm),
            "eye-l": -4 * sign,
            "eye-r": -4 * sign,
            all: -1.5 * sign,
            "brow-l": 4,
            "brow-r": -4,
        });
        this.look(across / far, down / far);
    }

    /** `turned`: it sits on the side of a card, with its head to the right. */
    gaze(rect, turned = false) {
        const me = this.element.getBoundingClientRect();
        const across = rect.left + rect.width / 2 - (me.left + me.width / 2);
        const down = rect.top + rect.height / 2 - (me.top + me.height * 0.15);
        const far = Math.hypot(across, down) || 1;
        if (turned) this.look(down / far, -across / far);
        else this.look(across / far, down / far);
    }

    worried() {
        this.stop();
        this.face("sad");
        this.look();
        this.pose({ "arm-l": -14, "arm-r": 14, "claw-l": 12, "claw-r": -12, "brow-l": -14, "brow-r": 14 });
    }
}
