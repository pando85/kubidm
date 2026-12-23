// The crab that moves about on the pages of "My account" and says the message of the page in a bubble.
//
// The server writes the message into the page as before, with what the crab needs to know about it (see
// views/guide_texts.rs). This reads it from there, so there are no words in here. guide_crab.js starts
// it, and shows the message in the page if anything of this does not load.
//
// The director decides which entrance, Place where it stands, and Crab moves. htmx replaces parts of
// the page at any time: `sync` looks again what the page says after each of its answers.

import { Director, ORDER } from "./guide_crab_director.mjs";
import { Crab, DOWN, Pauses, SOFT, UP, animate, clamp, halt, lessMotion, move } from "./guide_crab_figure.mjs";
import { ANYWAY, FIELDS, IF_FREE, Place, box, inView, isPhone, isShown, pageWidth } from "./guide_crab_place.mjs";

const PREFIX = "kubidm-guide-crab.";
const LOADING_LIMIT = 4000;
/** After so long without typing, clicking or scrolling, somebody hesitates. */
const HESITATION = 4000;
/** "Tips are off" stays for so long, and up to six times as long while somebody is at it. */
const GOODBYE = 10_000;
const GOODBYES = 6;
const FALL = "cubic-bezier(.1,.7,.3,1)";
const RISE = "cubic-bezier(.3,1.4,.5,1)";
const forwards = { fill: "forwards" };

const root = document.documentElement;
const hover = matchMedia("(hover: hover)");

function storage() {
    try {
        return window.localStorage;
    } catch {
        return null;
    }
}

const inTime = (promise, ms) =>
    new Promise((done, failed) => {
        const limit = setTimeout(() => failed(new Error("too slow")), ms);
        promise.then(done, failed).finally(() => clearTimeout(limit));
    });

class Companion {
    constructor(template) {
        const content = document.importNode(template.content, true);
        const find = (name) => content.querySelector(`.crab-${name}`);
        this.mate = find("mate");
        this.bubble = find("bubble");
        this.stand = find("stand");
        this.fly = find("fly");
        this.hold = find("grip");
        this.rest = find("rest");
        this.seat = find("seat");
        this.label = find("label");
        this.live = find("live");
        this.words = { title: this.bubble.querySelector("b"), text: find("text"), call: find("call") };
        this.buttons = { got: find("got"), off: find("off"), undo: find("undo") };
        this.about = find("about");
        this.calls = [...find("calls").children].map((call) => call.textContent);
        this.said = { tip: template.dataset.crabTip, ready: template.dataset.crabReady };

        const figure = find("fly").querySelector(".crab");
        const copy = () => figure.cloneNode(true);
        // Peek has the claws in front of the edge of a card, and the rest of it behind.
        const claws = copy();
        claws.classList.add("only-claws");
        for (const part of claws.querySelectorAll(".all > :not(.arm-l, .arm-r), .star")) part.remove();
        this.hold.append(claws);
        this.seat.append(copy());
        this.crab = new Crab(figure);
        this.grip = new Crab(claws);
        this.tiny = new Crab(this.seat.firstElementChild);

        this.place = new Place(this);
        // Behind a reset link there is no key: the next one can be for somebody else.
        const { crabKey } = template.dataset;
        this.director = new Director({ key: PREFIX + crabKey, storage: crabKey ? storage() : null });
        /** What it is doing now, step by step. Anything new calls this off. */
        this.pauses = new Pauses();
        /** When it will come. */
        this.arrival = new Pauses();
        this.plan = null;
        this.tip = null;
        this.act = null;
        this.isTalking = false;
        /** The focus goes into the bubble as soon as that can be seen. */
        this.wantsFocus = false;
        this.isOff = false;
        /** "off" or "on", while the server is asked. */
        this.asking = "";
        this.seen = new Set();
        this.typedAt = 0;
        this.scrolledAt = 0;
        this.width = pageWidth();
    }

    pictures() {
        return [...this.fly.querySelectorAll("img")].map((image) => image.decode());
    }

    start() {
        this.director.arrive();
        this.listen();
        this.sync();
    }

    /** What it is doing, for the tests. */
    status(what) {
        root.dataset.crabDoes = what;
    }

    // The page -------------------------------------------------------------------------------------

    /** Its elements stand at the end of the content, also after htmx has replaced that. */
    goHome() {
        const main = document.querySelector("main");
        if (!main) return false;
        if (this.live.parentNode !== main) main.append(this.rest, this.live);
        if (main !== this.main) {
            this.main = main;
            this.resizing?.disconnect();
            this.resizing = new ResizeObserver(() => this.rest.hidden || this.place.putRest());
            this.resizing.observe(main);
        }
        return true;
    }

    /** What the page says now. */
    read() {
        const element = document.querySelector("#guide-tip[data-crab-why]");
        if (!element) return null;
        const { guideAction, crabWhy, crabAbout, crabNear, crabTitle, crabText } = element.dataset;
        return {
            element,
            // What it says after a success is something else than what it explains there.
            id: "crabCheer" in element.dataset ? `${guideAction}!` : guideAction,
            why: crabWhy,
            about: crabAbout,
            near: crabNear,
            title: crabTitle,
            text: crabText,
            isTask: "crabTask" in element.dataset,
            isCheer: "crabCheer" in element.dataset,
        };
    }

    /** After every change of the page. */
    sync() {
        if (!this.goHome()) {
            this.leaveNow();
            return;
        }
        const tip = this.read();
        if (!tip) {
            this.withoutTip();
            return;
        }
        const wasOff = this.isOff;
        this.isOff = false;
        const before = this.tip;
        this.tip = tip;
        if (this.asking === "on") {
            // "Undo": the message is known, so it only goes back to its place.
            this.asking = "";
            this.director.forgive();
            this.seen.add(tip.id);
            if (this.isTalking) this.tuck();
            else this.showRest();
            return;
        }
        if (this.asking === "off") this.asking = "";
        if (before?.element === tip.element && !wasOff) {
            this.checkTarget();
            return;
        }
        if (before && before.id === tip.id && before.isCheer === tip.isCheer && !wasOff) {
            // The same message on a new copy of the page. It is not said again.
            const { plan } = this;
            if (this.isTalking) this.leaveNow();
            if (plan) this.later(tip, plan.ms, plan.isQuiet);
            this.showRest({ quiet: true });
            return;
        }
        this.leaveNow();
        this.showRest({ quiet: true });
        this.announce(tip);
    }

    withoutTip() {
        const { asking } = this;
        const note = document.querySelector("#guide-tip.k-tip-off");
        this.asking = "";
        this.cancel();
        this.tip = null;
        if (this.isOff) return;
        this.isOff = true;
        // Whoever turns it on again wants to see it. A page without a message is something else.
        if (note || document.querySelector("#tips-on:not(:checked)")) this.seen.clear();
        if (asking === "off" && note && this.isTalking && this.mate.isConnected) {
            this.sayOff(note);
            return;
        }
        this.leaveNow();
        this.status("off");
    }

    /** Something else on the page changed. Is what it talks about still there? */
    checkTarget() {
        if (!this.isTalking) {
            if (!this.rest.hidden) this.place.putRest();
            return;
        }
        if (!this.mate.isConnected) {
            this.leaveNow();
            this.showRest();
            return;
        }
        this.lookFor(this.tip);
        if (!this.place.thing()) this.tuck();
    }

    /** What a message is about. The first one that can be seen counts. */
    lookFor(tip) {
        const find = (selector) => {
            const all = selector ? [...document.querySelectorAll(selector)] : [];
            return all.find((element) => isShown(box(element))) ?? null;
        };
        this.place.target = find(tip.about);
        this.place.near = find(tip.near);
    }

    // When it comes ---------------------------------------------------------------------------------

    announce(tip) {
        if (this.seen.has(tip.id) && !tip.isCheer) return;
        if (tip.isTask && tip.why === "scene") this.later(tip, HESITATION, true);
        else this.later(tip, tip.why === "happened" ? 450 : 800);
    }

    /** `isQuiet`: only after so much time in which nothing was typed, clicked or scrolled. */
    later(tip, ms, isQuiet = false) {
        this.arrival.stop();
        this.plan = { tip, ms, isQuiet };
        this.status("coming");
        this.arrival.later(ms, () => {
            if (this.isBusy()) {
                this.later(tip, 3000, true);
                return;
            }
            this.plan = null;
            this.offer(tip);
        });
    }

    cancel() {
        this.arrival.stop();
        this.plan = null;
    }

    /** Somebody does something. Who waits for a quiet moment waits longer. */
    disturb() {
        if (this.plan?.isQuiet) this.later(this.plan.tip, this.plan.ms, true);
    }

    isBusy() {
        const field = document.activeElement?.matches(FIELDS) ? document.activeElement : null;
        const isTyping = Date.now() - this.typedAt < 3000 || (field && field.value !== "");
        return isTyping || document.hidden || document.body.classList.contains("modal-open");
    }

    offer(tip) {
        if (this.isOff || this.isTalking) return;
        const isInField = document.activeElement?.matches(FIELDS);
        if (this.director.wantsPeace() || (isPhone() && isInField)) {
            this.act = { amount: "title", entrance: ORDER[tip.why]?.[0] ?? "peek" };
            this.nudge(tip);
        } else {
            this.talk(tip);
        }
    }

    // Talking ---------------------------------------------------------------------------------------

    write({ title, text, call = "", isSerious = false, isOff = false }) {
        this.words.call.textContent = call;
        this.words.call.hidden = !call;
        this.words.title.textContent = title;
        this.words.text.textContent = text;
        this.buttons.off.hidden = isOff;
        this.buttons.undo.hidden = !isOff;
        this.bubble.classList.toggle("is-serious", isSerious);
    }

    /** For screen readers, once. */
    say(...words) {
        this.live.textContent = "";
        this.pauses.later(80, () => (this.live.textContent = words.filter(Boolean).join(" ")));
    }

    /** Off the page at once, and ready for the next time. */
    clear() {
        const { mate, stand, bubble, hold } = this;
        this.pauses.stop();
        this.crab.still();
        this.grip.still();
        halt(mate);
        halt(this.seat);
        halt(this.label);
        this.tiny.still();
        this.crab.element.classList.remove("no-arms");
        for (const side of ["l", "r"]) this.grip.part(`claw-${side}`).style.opacity = "";
        this.grip.element.style.opacity = "";
        hold.style.visibility = "";
        this.reset("");
        mate.hidden = true;
        for (const element of [mate, stand, bubble]) element.removeAttribute("style");
        this.place.getOff();
        mate.remove();
        this.isTalking = false;
        this.wantsFocus = false;
    }

    /** Before a place is tried. */
    reset(entrance, isSmall = false) {
        const { mate, stand, bubble, place } = this;
        place.getOff();
        if (this.main && mate.parentNode !== this.main) this.main.append(mate);
        mate.className = isSmall ? "crab-mate is-small" : "crab-mate";
        mate.dataset.entrance = entrance;
        for (const element of [mate, stand, bubble]) element.removeAttribute("style");
        stand.style.opacity = "0";
    }

    leaveNow() {
        this.cancel();
        this.clear();
        this.hideRest();
    }

    /**
     * Comes and speaks, in the way that the director chooses. It only does so if it covers nothing that is
     * needed. `asked`: somebody pressed the crab in its place. Then it comes in any case, without a show.
     */
    talk(tip, { asked = false, wantsFocus = false } = {}) {
        this.cancel();
        this.clear();
        this.wantsFocus = wantsFocus;
        this.hideRest();
        this.tip = tip;
        this.lookFor(tip);
        const isSerious = tip.why === "warning";
        // The longest call, so that the bubble fits whichever it is.
        const longest = tip.isCheer && !asked ? this.calls.reduce((a, b) => (a.length > b.length ? a : b)) : "";
        this.write({ ...tip, isSerious, call: longest });
        this.bubble.classList.add("is-waiting");
        this.mate.hidden = false;

        const isSmall = asked || this.director.amount(tip.id) === "short";
        const fits = (must) => (entrance, variation) => {
            this.reset(entrance, isSmall);
            return this.place.put(entrance, variation, must);
        };
        let act;
        if (asked) {
            const [entrance, variation] = isSerious ? ["peek", "claws-right"] : ["pop", "leap"];
            act = { entrance, variation, amount: "short", rare: "", asked, serious: isSerious };
            fits(ANYWAY)(entrance, variation);
        } else {
            act = this.director.choose(
                {
                    tip: tip.id,
                    why: this.director.situation(tip.why),
                    task: tip.isTask,
                    cheer: tip.isCheer,
                    calls: this.calls.length,
                },
                fits(IF_FREE),
            );
        }
        this.seen.add(tip.id);
        this.act = act ?? { entrance: ORDER[tip.why]?.[0] ?? "peek", amount: "title", rare: "" };
        if (this.act.amount === "title" || this.act.amount === "corner") {
            this.clear();
            this.nudge(tip);
            return;
        }
        const call = act.call === undefined ? "" : this.calls[act.call];
        this.write({ ...tip, isSerious, call });
        this.mate.dataset.act = [act.variation, act.landing, act.cheer, act.rare].filter(Boolean).join(" ");
        this.isTalking = true;
        this.scrolledAt = scrollY;
        this.say(this.said.tip, call, tip.title, tip.text);
        this.status("talking");
        this.perform(tip, act);
    }

    async perform(tip, act) {
        const { crab, place, stand } = this;
        if (act.serious || lessMotion()) {
            // No jumping when it is serious: it is just there, and so is its face.
            this.mate.classList.toggle("is-calm", Boolean(act.serious));
            if (act.entrance === "peek") this.holdOn();
            if (act.serious) crab.worried();
            else if (tip.isCheer) crab.face("happy");
            this.showBubble();
            stand.style.opacity = "";
            animate(this.mate, [{ opacity: 0 }, { opacity: 1 }], { duration: 240 });
            if (place.target && act.entrance !== "peek" && !act.serious) crab.pointAt(box(place.target));
            return;
        }
        await this[`${act.entrance}Comes`](act);
        if (act.cheer) {
            const isHolding = act.entrance === "peek";
            if (isHolding) {
                this.letGo();
                crab.pose({ "arm-l": 34, "arm-r": -34, "claw-l": -30, "claw-r": 30 });
            }
            await crab.cheer(this.fly, 34, act.cheer);
            if (isHolding) {
                crab.pose();
                this.holdOn();
            }
        }
        if (act.amount === "full" || act.asked) await this.pointOut();
        else if (place.target) crab.gaze(box(place.target));
        crab.blinkSometimes();
    }

    /** "Tips are off": the words of the server, with the way back. */
    sayOff(note) {
        const { bubble, crab } = this;
        const [, title, text] = note.querySelector("p").textContent.match(/^(.*?\.)\s*(.*)$/s) ?? ["", "", ""];
        const height = bubble.offsetHeight;
        const hadFocus = bubble.contains(document.activeElement);
        this.pauses.stop();
        crab.stop();
        this.place.target = null;
        this.place.near = null;
        this.write({ title, text, isOff: true });
        if (hadFocus) this.buttons.undo.focus({ preventScroll: true });
        // The bubble gets shorter, and stays at the crab.
        if (bubble.style.top && bubble.dataset.tail !== "up") {
            bubble.style.top = `${parseFloat(bubble.style.top) + height - bubble.offsetHeight}px`;
        }
        this.say(title, text);
        this.status("off");
        // It may still have been on its way.
        halt(this.mate);
        this.behind(false);
        this.showBubble();
        this.showClaws(true);
        this.grip.element.style.opacity = "";
        this.stand.style.translate = "";
        this.stand.style.opacity = "";
        crab.face();
        crab.pose();
        crab.look();
        if (this.act.entrance === "peek") this.holdOn();
        else crab.wave(2);
        const goodbye = (times) =>
            this.pauses.later(GOODBYE, () => {
                const isInUse =
                    this.bubble.querySelector(":focus-visible") || (hover.matches && this.mate.matches(":hover"));
                if (isInUse && times > 1) goodbye(times - 1);
                else this.tuck();
            });
        goodbye(GOODBYES);
    }

    /** A short glow around the thing that the message is about. */
    ring(element) {
        const color = "color-mix(in srgb, var(--k-link) 45%, transparent)";
        element.animate(
            [
                { boxShadow: `0 0 0 0 ${color}` },
                { boxShadow: `0 0 0 7px ${color}`, offset: 0.35 },
                { boxShadow: "0 0 0 12px transparent" },
            ],
            { duration: 1100, easing: "ease-out" },
        );
    }

    async pointOut() {
        const { target } = this.place;
        if (!target?.isConnected || !inView(box(target))) return;
        this.ring(target);
        if (this.act.entrance === "peek") {
            // It already sits on the right card: it looks at the thing, and taps on the edge.
            this.crab.gaze(box(target), this.mate.classList.contains("is-edge"));
            const isLeft = box(target).left < box(this.stand).left + this.stand.offsetWidth / 2;
            const tap = `rotate(${isLeft ? -26 : 26}deg)`;
            move(this.grip.part(isLeft ? "claw-l" : "claw-r"), [
                [0, "none"],
                [120, tap],
                [230, "none"],
                [350, tap],
                [460, "none"],
            ]);
            return;
        }
        this.crab.pointAt(box(target));
        await this.pauses.wait(2400);
        this.crab.pose();
        if (target.isConnected) this.crab.gaze(box(target));
    }

    /** Goes to its resting place. "wave" says goodbye first; "quick" is for Escape and for a click elsewhere. */
    async tuck(how = "quick") {
        if (!this.isTalking) return;
        const { crab, mate, bubble, act } = this;
        const hadFocus = this.wantsFocus || mate.contains(document.activeElement);
        this.isTalking = false;
        this.wantsFocus = false;
        this.status("going");
        this.pauses.stop();
        crab.stop();
        crab.face();
        crab.pose();
        crab.look();
        if (lessMotion() || act.serious) {
            animate(mate, [{ opacity: 1 }, { opacity: 0 }], { duration: 160, ...forwards });
            await this.pauses.wait(150);
        } else {
            const isHolding = act.entrance === "peek";
            if (how === "wave" && !this.isOff) {
                if (isHolding) {
                    this.letGo();
                    crab.face("happy");
                }
                if (act.rare === "hat") await crab.hat();
                else if (act.amount !== "short") await crab.wave(2);
                if (isHolding) {
                    this.holdOn();
                    crab.face();
                }
            }
            const away = isPhone() ? `translateY(${bubble.offsetHeight + 40}px)` : "scale(.94)";
            move(
                bubble,
                [
                    [0, "none", SOFT, 1],
                    [130, away, SOFT, 0],
                ],
                forwards,
            );
            await this[`${act.entrance}Goes`]();
        }
        this.clear();
        if (this.isOff) {
            this.hideRest();
            this.status("off");
            if (hadFocus) this.focusContent();
            return;
        }
        this.showRest();
        if (hadFocus) this.rest.focus({ preventScroll: true });
    }

    /** The button with the focus is gone. Go on at the content, like credentials.js does. */
    focusContent() {
        const next = this.main?.querySelector("h2");
        if (!next) return;
        next.tabIndex = -1;
        next.focus({ preventScroll: true });
    }

    // The three entrances ---------------------------------------------------------------------------

    showBubble() {
        this.bubble.classList.remove("is-waiting");
        if (this.wantsFocus) this.buttons.got.focus({ preventScroll: true });
        this.wantsFocus = false;
    }

    /** The bubble comes when the crab has arrived. On a phone it is the sheet, and was there first. */
    speak() {
        if (isPhone()) return;
        this.showBubble();
        const from = {
            down: "translateY(16px)",
            up: "translateY(-16px)",
            left: "translateX(-22px)",
            right: "translateX(22px)",
        }[this.bubble.dataset.tail];
        move(this.bubble, [
            [0, `${from ?? ""} scale(.86)`, UP, 0],
            [170, "scale(1.025)", SOFT, 1],
            [270, "none", SOFT, 1],
        ]);
    }

    async sheetUp(ms) {
        if (!isPhone()) return;
        this.showBubble();
        move(this.bubble, [
            [0, `translateY(${this.bubble.offsetHeight + 40}px)`, UP],
            [260, "translateY(-4px)"],
            [360, "none"],
        ]);
        await this.pauses.wait(ms);
    }

    appear() {
        this.stand.style.opacity = "";
    }

    /** While it is behind the card, only what is above the edge can be seen. */
    behind(isBehind) {
        this.mate.classList.toggle("is-behind", isBehind && !isPhone());
    }

    /** The claws of Peek over the edge. */
    holdOn() {
        this.hold.style.visibility = "";
        this.crab.element.classList.add("no-arms");
        this.grip.pose({ "claw-l": 150, "claw-r": -150 });
    }

    letGo() {
        this.crab.element.classList.remove("no-arms");
        this.hold.style.visibility = "hidden";
    }

    showClaws(areShown) {
        for (const side of ["l", "r"]) this.grip.part(`claw-${side}`).style.opacity = areShown ? "" : "0";
    }

    /** A claw takes hold of the edge. */
    hook(side, late) {
        const sign = side === "l" ? 1 : -1;
        const open = `translateY(9%) rotate(${sign * 70}deg) scale(.3)`;
        move(this.grip.part(`claw-${side}`), [
            [0, open, SOFT, 0],
            [late + 1, open, UP, 0],
            [late + 130, `rotate(${sign * -12}deg) scale(1.08)`, SOFT, 1],
            [late + 220, "none", SOFT, 1],
        ]);
    }

    /** Up to where it holds on. In percent of what can be seen of it. */
    rise(from, late = 0) {
        move(
            this.fly,
            [
                [0, `translateY(${from}%)`],
                [late + 1, `translateY(${from}%)`, RISE],
                [late + 250, "none"],
            ],
            forwards,
        );
    }

    async glance() {
        this.crab.look(-1, 0);
        await this.pauses.wait(230);
        this.crab.look(1, 0);
        await this.pauses.wait(230);
        this.crab.look();
    }

    async peekComes(act) {
        const HIDDEN = 104;
        const EYES = 52;
        const { crab, fly, pauses } = this;
        await this.sheetUp(240);
        this.holdOn();
        if (act.rare === "wrong-side") {
            await this.peekWrong(HIDDEN, EYES);
        } else if (act.amount === "short") {
            this.appear();
            this.rise(HIDDEN);
            this.hook("l", 40);
            this.hook("r", 80);
            await pauses.wait(260);
        } else if (act.variation.startsWith("eyes")) {
            // The eyes come up slowly and look about, and then the claws take hold.
            this.showClaws(false);
            move(
                fly,
                [
                    [0, `translateY(${HIDDEN}%)`],
                    [420, `translateY(${EYES}%)`],
                    [980, `translateY(${EYES}%)`],
                ],
                forwards,
            );
            this.appear();
            await pauses.wait(430);
            await this.glance();
            crab.blink();
            await pauses.wait(110);
            this.showClaws(true);
            this.hook("l", 0);
            this.hook("r", 0);
            this.rise(EYES, 130);
            await pauses.wait(400);
        } else if (act.variation.startsWith("one-eye")) {
            // Tilted, so that only one eye looks over the edge; down again, and then all of it.
            const tilt = act.variation.endsWith("left") ? 16 : -16;
            this.showClaws(false);
            move(
                fly,
                [
                    [0, `translateY(110%) rotate(${tilt}deg)`, UP],
                    [260, `translateY(64%) rotate(${tilt}deg)`],
                    [820, `translateY(64%) rotate(${tilt}deg)`],
                    [960, `translateY(112%) rotate(${tilt * 0.6}deg)`],
                ],
                forwards,
            );
            this.appear();
            await pauses.wait(330);
            crab.blink();
            await pauses.wait(260);
            crab.look(tilt > 0 ? 1 : -1, 0);
            await pauses.wait(400);
            crab.look();
            this.showClaws(true);
            this.hook("l", 0);
            this.hook("r", 60);
            this.rise(HIDDEN, 160);
            await pauses.wait(420);
        } else {
            // One claw, the other claw, the eyes, and then the rest. Good news doesn't wait for a look around.
            const up = act.cheer ? 640 : 1080;
            move(fly, [
                [0, `translateY(${HIDDEN}%)`],
                [420, `translateY(${HIDDEN}%)`, UP],
                [600, `translateY(${EYES}%)`],
                [up, `translateY(${EYES}%)`, RISE],
                [up + 250, "none"],
            ]);
            this.appear();
            this.hook("l", 0);
            this.hook("r", 150);
            await pauses.wait(640);
            if (!act.cheer) await this.glance();
            await pauses.wait(200);
            crab.blink();
        }
        this.speak();
        await pauses.wait(260);
    }

    /** Rare: it comes up at the wrong end, sees that nobody is there, and tries again. */
    async peekWrong(hidden, eyes) {
        const { crab, grip, stand, fly, pauses } = this;
        const at = box(stand);
        let off;
        if (isPhone()) {
            const isRight = stand.offsetLeft > pageWidth() / 2;
            off = isRight ? 14 - stand.offsetLeft : pageWidth() - 34 - stand.offsetWidth - stand.offsetLeft;
        } else {
            const card = box(this.place.card ?? this.main);
            const isRight = at.left + at.width / 2 > card.left + card.width / 2;
            off = isRight ? card.left + 18 - at.left : card.right - 18 - at.right;
        }
        const away = Math.sign(off);
        stand.style.translate = `${off}px 0`;
        grip.element.style.opacity = "0";
        this.appear();
        move(
            fly,
            [
                [0, `translateY(${hidden}%)`, UP],
                [220, `translateY(${eyes}%)`],
                [1010, `translateY(${eyes}%)`],
                [1140, `translateY(${hidden}%)`],
            ],
            forwards,
        );
        crab.look(away, 0);
        await pauses.wait(420);
        crab.look(-away, 0);
        crab.raiseBrows();
        await pauses.wait(780);
        stand.style.translate = "";
        grip.element.style.opacity = "";
        crab.look();
        this.rise(hidden, 120);
        this.hook("l", 0);
        this.hook("r", 60);
        await pauses.wait(380);
    }

    async peekGoes() {
        for (const [side, sign, delay] of [
            ["l", 1, 0],
            ["r", -1, 90],
        ]) {
            move(
                this.grip.part(`claw-${side}`),
                [
                    [0, "none", SOFT, 1],
                    [120, `rotate(${sign * 20}deg)`, SOFT, 1],
                    [240, `translateY(8%) rotate(${sign * 70}deg) scale(.4)`, SOFT, 0],
                ],
                { ...forwards, delay },
            );
        }
        move(
            this.fly,
            [
                [0, "none"],
                [170, "translateY(52%)"],
                [270, "translateY(52%)"],
                [400, "translateY(104%)"],
            ],
            forwards,
        );
        await this.pauses.wait(390);
    }

    async popComes(act) {
        const { crab, fly, stand, pauses } = this;
        const phone = isPhone();
        const isShort = act.amount === "short";
        await this.sheetUp(170);
        const deep = stand.offsetHeight + 30;
        const top = phone ? 26 : 74;
        const near = phone ? 1.16 : 1.26;
        const from = `translateY(${deep}px)`;
        // Not further than the page, which would then scroll sideways.
        const aside = Math.min(phone ? 150 : 230, Math.max(0, pageWidth() - 12 - box(stand).right));
        const jump = {
            small: [
                [0, from, FALL],
                [230, `translateY(${-top / 3}px)`, DOWN],
                [340, "none"],
            ],
            // One leap from behind the edge, a little towards you, and down on its feet.
            leap: [
                [0, `${from} scale(.9)`, FALL],
                [330, `translateY(${-top}px) scale(${near})`, DOWN],
                [520, "none"],
            ],
            close: [
                [0, `${from} scale(.8)`, FALL],
                [330, `translateY(${-top * 0.6}px) scale(${phone ? 1.45 : 1.75})`],
                [480, `translateY(${-top * 0.7}px) scale(${phone ? 1.48 : 1.8})`, DOWN],
                [680, "none"],
            ],
            flip: [
                [0, `${from} rotate(0deg)`, FALL],
                [360, `translateY(${-top * 1.3}px) rotate(-215deg) scale(1.08)`, DOWN],
                [600, "translateY(0px) rotate(-360deg)"],
            ],
            hops: [
                [0, from, UP],
                [190, `translateY(${deep * 0.62}px)`, DOWN],
                [340, from],
                [520, from, FALL],
                [850, `translateY(${-top}px) scale(${near})`, DOWN],
                [1040, "none"],
            ],
            arc: [
                [0, `translate(${aside}px, ${deep}px) rotate(26deg)`, FALL],
                [360, `translate(${aside * 0.41}px, ${-top * 1.1}px) rotate(8deg) scale(1.1)`, DOWN],
                [620, "none"],
            ],
        }[isShort ? "small" : act.variation];
        const [ms] = jump[jump.length - 1];
        if (act.variation === "hops" && !isShort) pauses.later(520, () => crab.air(520, 1.3));
        else crab.air(ms, 1.3);
        this.behind(true);
        move(fly, jump);
        this.appear();
        await pauses.wait(ms - 10);
        this.behind(false);
        if (act.landing === "slip") {
            pauses.later(700, () => this.speak());
            await crab.slip();
        } else if (act.landing === "wobble") {
            pauses.later(200, () => this.speak());
            await crab.wobble();
        } else {
            crab.land(isShort ? 0.7 : act.landing === "deep" ? 1.9 : 1.2);
            this.speak();
        }
        await pauses.wait(240);
        if (!act.cheer && !isShort) await crab.wave(2);
    }

    async popGoes() {
        const deep = this.stand.offsetHeight + (isPhone() ? innerHeight - this.place.floor() + 60 : 20);
        this.crab.air(380);
        this.behind(true);
        move(
            this.fly,
            [
                [0, "none", UP],
                [130, "translateY(-14px)", DOWN],
                [380, `translateY(${deep}px)`],
            ],
            forwards,
        );
        await this.pauses.wait(360);
    }

    async walkComes(act) {
        const { crab, fly, pauses, stand } = this;
        const isShort = act.amount === "short";
        await this.sheetUp(240);
        const isLeft = act.variation.endsWith("left");
        const forth = isLeft ? 1 : -1;
        const at = box(stand);
        const isOnCard = this.mate.classList.contains("is-on");
        const { start, room } = this.place.way;
        // Along the card from its end, and along the sheet of a phone from beyond the screen.
        let whole = isLeft ? at.right + 10 : pageWidth() - at.left + 10;
        if (isOnCard) whole = Math.max(24, Math.abs(start));
        const way = isShort ? Math.min(150, whole) : whole;
        const from = isLeft ? -way : way;
        const time = clamp(way * (isShort ? 1.6 : 2.1), isShort ? 260 : 620, 1250);
        const go = async (begin, end, slow = 1) => {
            const ms = Math.max(170, time * Math.abs(end - begin) * slow);
            const direction = end > begin ? forth : -forth;
            crab.look(direction, 0);
            crab.scuttle(ms, direction);
            move(
                fly,
                [
                    [0, `translateX(${from * (1 - begin)}px)`, "cubic-bezier(.35,.2,.6,.9)"],
                    [ms, `translateX(${from * (1 - end)}px)`],
                ],
                forwards,
            );
            this.appear();
            await pauses.wait(ms);
        };
        if (isOnCard) {
            // Up at the end of the card, and then along its edge.
            this.behind(true);
            crab.look(forth, 0);
            move(
                fly,
                [
                    [0, `translate(${from}px, 104%)`, UP],
                    [200, `translate(${from}px, -7%)`],
                    [290, `translate(${from}px, 0)`],
                ],
                forwards,
            );
            this.appear();
            await pauses.wait(300);
            this.behind(false);
        }
        if (act.rare === "overshoot") {
            // It walks past its place, notices, and comes back.
            const most = isOnCard ? clamp(room, 40, 120) : 120;
            const beyond = clamp(way * 0.3, 40, most) / way;
            await go(0, 1 + beyond);
            crab.look(-forth, 0);
            crab.raiseBrows();
            crab.land(0.5);
            await pauses.wait(560);
            await go(1 + beyond, 1, 1.5);
        } else if (isShort || act.variation.startsWith("brisk")) {
            await go(0, 1);
        } else if (act.variation.startsWith("look")) {
            await go(0, 0.55);
            crab.look(0, -1);
            await pauses.wait(380);
            crab.look(-forth * 0.8, -0.7);
            crab.blink();
            await pauses.wait(420);
            await go(0.55, 1);
        } else {
            // On tiptoe.
            for (const [begin, end] of [
                [0, 0.32],
                [0.32, 0.6],
                [0.6, 0.84],
                [0.84, 1],
            ]) {
                await go(begin, end, 0.9);
                if (end === 1) break;
                crab.look(end < 0.5 ? -forth : forth, 0);
                await pauses.wait(170);
            }
        }
        crab.look();
        crab.land(0.6);
        this.speak();
        await pauses.wait(260);
        crab.blink();
        await pauses.wait(260);
    }

    async walkGoes() {
        const { crab, fly, stand } = this;
        const at = box(stand);
        if (this.mate.classList.contains("is-on")) {
            // To the nearer end of the card, and down behind it.
            const card = box(this.mate.parentNode);
            const right = card.right - at.right;
            const left = at.left - card.left;
            const direction = right <= left ? 1 : -1;
            const way = direction * Math.max(0, Math.min(right, left) - 6);
            const ms = clamp(Math.abs(way) * 2, 260, 800);
            this.behind(true);
            crab.look(direction, 0);
            crab.scuttle(ms, direction);
            move(
                fly,
                [
                    [0, "none", "cubic-bezier(.4,0,.7,.9)"],
                    [ms, `translate(${way}px, 0)`, DOWN],
                    [ms + 200, `translate(${way}px, 104%)`],
                ],
                forwards,
            );
            await this.pauses.wait(ms + 190);
            return;
        }
        const way = pageWidth() - at.left + 10;
        const ms = clamp(way * 1.7, 450, 1100);
        crab.look(1, 0);
        crab.scuttle(ms, 1);
        move(
            fly,
            [
                [0, "none", "cubic-bezier(.5,0,.8,.8)"],
                [ms, `translateX(${way}px)`],
            ],
            forwards,
        );
        await this.pauses.wait(ms - 20);
    }

    // The resting place -----------------------------------------------------------------------------

    hideRest() {
        this.rest.hidden = true;
        this.rest.classList.remove("has-tip");
        this.label.textContent = "";
    }

    showRest({ quiet = false } = {}) {
        if (this.isOff || !this.tip) {
            this.hideRest();
            return;
        }
        const wasHidden = this.rest.hidden;
        this.about.textContent = this.tip.title;
        this.rest.hidden = false;
        this.place.putRest();
        if (!this.plan) this.status("resting");
        if (wasHidden && !quiet) {
            move(this.seat, [
                [0, "translateY(100%)", UP],
                [240, "translateY(-6%)"],
                [340, "none"],
            ]);
        }
    }

    /**
     * It has something to say, but there is no room, or this is known by now: the title beside it for a
     * while, and later only the crab.
     */
    async nudge(tip) {
        const { seat, label, tiny, pauses } = this;
        const { amount, entrance } = this.act;
        this.seen.add(tip.id);
        this.place.target = null;
        this.place.near = null;
        this.hideRest();
        this.showRest({ quiet: true });
        if (amount === "corner") {
            move(seat, [
                [0, "translateY(100%)", UP],
                [240, "none"],
            ]);
            return;
        }
        this.rest.classList.add("has-tip");
        label.textContent = tip.title;
        if (!this.place.putLabel()) label.textContent = "";
        this.place.putRest();
        this.say(this.said.ready, tip.title);
        this.status("waiting");
        if (lessMotion() || tip.why === "warning") {
            animate(label, [{ opacity: 0 }, { opacity: 1 }], { duration: 240 });
        } else {
            // The same idea as the large entrance, in the size of the corner.
            const late = entrance === "walk" ? 700 : 500;
            if (entrance === "walk") {
                const from = Math.min(110, Math.max(0, pageWidth() - 4 - box(seat).right));
                tiny.scuttle(700, -1);
                move(seat, [
                    [0, `translateX(${from}px)`, "linear"],
                    [700, "none"],
                ]);
            } else {
                move(seat, [
                    [0, "translateY(100%)", UP],
                    [260, "translateY(55%)"],
                    [760, "translateY(55%)", UP],
                    [980, "none"],
                ]);
            }
            move(label, [
                [0, "translateX(16px) scale(.9)", UP, 0],
                [late, "translateX(16px) scale(.9)", UP, 0],
                [late + 200, "none", SOFT, 1],
            ]);
            await pauses.wait(1000);
            if (tip.isCheer) {
                tiny.face("happy");
                await tiny.hop(tiny.part("all"), 14, 14);
            } else {
                tiny.blink();
                await tiny.wave(2);
            }
        }
        await pauses.wait(7000);
        tiny.face();
        label.textContent = "";
        this.place.putRest();
    }

    // What people do --------------------------------------------------------------------------------

    /** Asks the server, with the form in the page that does the same without this script. */
    ask(what) {
        const form = document.querySelector("#guide-tip form");
        if (!form || this.asking) return;
        this.asking = what;
        form.requestSubmit();
    }

    pressRest(event) {
        const tip = this.tip;
        if (!tip) return;
        // Whoever had the focus here goes on in the bubble.
        const wantsFocus = event.detail === 0 || this.rest.contains(document.activeElement);
        this.director.forgive();
        this.talk(tip, { asked: true, wantsFocus });
    }

    sendAway() {
        if (!this.act?.asked && !this.isOff) this.director.sentAway();
        this.tuck();
    }

    listen() {
        const ours = (target) => this.mate.contains(target) || this.rest.contains(target);
        this.buttons.got.addEventListener("click", () => this.tuck("wave"));
        this.buttons.off.addEventListener("click", () => this.ask("off"));
        this.buttons.undo.addEventListener("click", () => this.ask("on"));
        this.stand.addEventListener("click", () => this.tuck());
        this.rest.addEventListener("click", (event) => this.pressRest(event));

        document.addEventListener("htmx:afterSettle", () => this.sync());
        document.addEventListener("htmx:historyRestore", () => this.sync());
        document.addEventListener("htmx:afterRequest", (event) => {
            // The page says why. The message stays, and so does the choice.
            if (this.asking && !event.detail.successful) this.asking = "";
        });

        document.addEventListener("keydown", (event) => {
            const isDialog = document.body.classList.contains("modal-open");
            if (event.key === "Escape" && this.isTalking && !isDialog) this.sendAway();
            this.disturb();
        });
        // A tap or a click beside it, but not the start of a scroll.
        let down = null;
        document.addEventListener("pointerdown", (event) => {
            down = { x: event.clientX, y: event.clientY };
            this.disturb();
        });
        document.addEventListener("pointerup", ({ target, clientX, clientY }) => {
            const isTap = down && Math.hypot(clientX - down.x, clientY - down.y) <= 10;
            down = null;
            if (!this.isTalking || !isTap || ours(target)) return;
            // Somebody who follows the advice did not send it away.
            if (target.closest?.("a, button, input, label, select, textarea, summary")) this.tuck();
            else this.sendAway();
        });
        document.addEventListener("input", (event) => {
            if (!event.target.matches?.(FIELDS)) return;
            this.typedAt = Date.now();
            this.disturb();
            this.tuck();
        });
        document.addEventListener("focusin", (event) => {
            if (isPhone() && event.target.matches?.(FIELDS)) this.tuck();
        });

        let isLooking = false;
        addEventListener(
            "scroll",
            () => {
                this.disturb();
                if (isLooking) return;
                isLooking = true;
                requestAnimationFrame(() => {
                    isLooking = false;
                    this.follow();
                });
            },
            { passive: true },
        );
        addEventListener("resize", () => {
            // The address bar of a phone comes and goes.
            if (this.width === pageWidth()) return;
            this.width = pageWidth();
            if (this.isTalking) {
                const hadFocus = this.wantsFocus || this.mate.contains(document.activeElement);
                this.clear();
                this.showRest();
                if (hadFocus && this.rest.hidden) this.focusContent();
                else if (hadFocus) this.rest.focus({ preventScroll: true });
            } else if (!this.rest.hidden) {
                this.place.putRest();
            }
        });
    }

    /** The page was scrolled. */
    follow() {
        if (!this.rest.hidden) this.place.putRest();
        if (!this.isTalking) return;
        if (isPhone()) {
            if (Math.abs(scrollY - this.scrolledAt) > 24) this.tuck();
            return;
        }
        // On a card it moves with the page, but the bar with "Save changes" stays where it is.
        const { card } = this.place;
        if (card && !card.matches(".k-savebar")) return;
        const at = box(this.bubble);
        const covers = ({ left, right, top, bottom }) =>
            left < at.right && right > at.left && top < at.bottom && bottom > at.top;
        if (this.place.untouchable().some(covers)) this.tuck();
    }
}

/** Loads what it needs. Fails if anything is missing, or takes too long. */
export async function prepare() {
    const template = document.getElementById("guide-crab");
    if (!template) throw new Error("no crab");
    const companion = new Companion(template);
    await inTime(Promise.all(companion.pictures()), LOADING_LIMIT);
    return () => companion.start();
}
