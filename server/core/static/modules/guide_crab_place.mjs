// Where the crab stands, with its bubble, and where it rests. No movement, no words and no memory.
//
// On a wide screen it lives on the cards: a message comes at the thing that it is about, never at the
// edge of the window. On a phone everything is a sheet at the bottom, at most a third of the screen.

import { clamp } from "./guide_crab_figure.mjs";

const phone = matchMedia("(max-width: 40rem)");
export const isPhone = () => phone.matches;
export const pageWidth = () => document.documentElement.clientWidth;
export const box = (element) => element.getBoundingClientRect();
export const isShown = (rect) => rect.width > 0 && rect.height > 0;
export const inView = (rect) => isShown(rect) && rect.bottom > 0 && rect.top < innerHeight;

const CARDS = ".k-card, .k-note, .k-savebar";
export const FIELDS =
    "main :is(input:not([type=checkbox], [type=radio], [type=button], [type=submit], [type=hidden]), textarea, select)";
/** Better not covered: links and buttons count more than words. */
const WORDS = [
    [".k-nav a, .k-out, .k-side a, main a, main button, main summary", 6],
    [
        ".k-say h1, .k-say p, main :is(h2, h3, p, label, dt, dd, small, legend), main li b, main .k-state, #unsaved-text",
        3,
    ],
];
/** These have a line below their words. */
const TABS = ".k-nav a, .k-out";
/** On a phone there is too little room to spare these too. */
const PATH = [".breadcrumb-item", 3];
/** How far the bubble may be from what it is about, on a wide screen. */
const NEAR = 190;
const ROOF = 4;

const rect = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height });
const wider = (r, by) => rect(r.left - by, r.top - by, r.width + 2 * by, r.height + 2 * by);
const overlap = (a, b) =>
    Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left)) *
    Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));
/** How far apart two rectangles are. */
const gapOf = (a, b) =>
    Math.hypot(Math.max(0, a.left - b.right, b.left - a.right), Math.max(0, a.top - b.bottom, b.top - a.bottom));

/** Free only at the thing, or in any case, since somebody asked for it. */
export const IF_FREE = false;
export const ANYWAY = true;

export class Place {
    /** The elements from templates/guide/crab.html. */
    constructor({ mate, stand, bubble, rest, seat, label }) {
        Object.assign(this, { mate, stand, bubble, rest, seat, label });
        /** What the message is about, and the card that the crab belongs to. Each may be null. */
        this.target = null;
        this.near = null;
        /** The way along a card, for a walk: from where, and how far it could go on. */
        this.way = { start: 0, room: 0 };
        this.card = null;
    }

    /** Never covered: what the message is about, the field in use, and the main buttons. */
    untouchable() {
        const list = [...document.querySelectorAll("main .btn-primary")];
        if (this.target) list.push(this.target);
        if (document.activeElement?.matches(FIELDS)) list.push(document.activeElement);
        return list.map(box).filter(inView);
    }

    others() {
        const list = [];
        for (const [selector, weight] of phone.matches ? WORDS : [...WORDS, PATH]) {
            for (const element of document.querySelectorAll(selector)) {
                if (this.mate.contains(element) || this.rest.contains(element)) continue;
                if (!inView(box(element))) continue;
                const words = document.createRange();
                words.selectNodeContents(element);
                const lines = element.matches(TABS) ? [box(element)] : words.getClientRects();
                for (const line of lines) if (inView(line)) list.push({ line, weight });
            }
        }
        for (const field of phone.matches ? [] : document.querySelectorAll(FIELDS)) {
            if (inView(box(field))) list.push({ line: box(field), weight: 6 });
        }
        return list;
    }

    /** The upper edge of the bar with Save, if it is at the bottom of the screen; if not, the bottom of the screen. */
    floor() {
        const bar = document.querySelector("main .k-savebar");
        const r = bar && box(bar);
        const isAtBottom = r && isShown(r) && r.top < innerHeight - 40 && r.bottom > innerHeight - 90;
        return isAtBottom ? r.top - 8 : innerHeight - (phone.matches ? 8 : 10);
    }

    /** What the message explains: a card, or the thing in it. */
    thing() {
        return this.near || this.target;
    }

    /** The card with the thing. `must`: brings it into view if it is not. */
    cardOf(must) {
        const card = this.thing()?.closest(CARDS);
        if (!card) return null;
        const r = box(card);
        if (r.top < 90 || r.top > innerHeight - 40) {
            if (!must) return null;
            card.scrollIntoView({ block: "center", behavior: "instant" });
        }
        return card;
    }

    /** What a place would cost. Infinity: it would cover something that is needed. */
    judge() {
        const keep = this.untouchable().map((r) => wider(r, 6));
        const words = this.others();
        const cost = (r) => {
            if (r.left < 4 || r.right > pageWidth() - 4 || r.top < ROOF || r.bottom > innerHeight - 2) return Infinity;
            if (keep.some((other) => overlap(r, other) > 0)) return Infinity;
            return words.reduce((sum, { line, weight }) => sum + overlap(r, line) * weight, 0);
        };
        return ({ crab, reach = crab, bubble, order = 0 }) => cost(reach) + (bubble ? cost(bubble) : 0) + order;
    }

    /** The bubble with its words, in the widths that it may have. */
    sizes(widths) {
        return widths.map((width) => {
            this.bubble.style.width = `${width}px`;
            return { width, height: this.bubble.offsetHeight };
        });
    }

    /** Where a bubble can be around the crab. `hang`: how far the claws reach below it. */
    bubblesAround(crab, sizes, { gap = 14, hang = 0, below = false } = {}) {
        const list = [];
        for (const { width, height } of sizes) {
            const inside = (left) => clamp(left, 10, Math.max(10, pageWidth() - 10 - width));
            const across = [crab.right - width + 6, crab.left - 6, crab.left + crab.width / 2 - width / 2].map(inside);
            for (const left of across) {
                list.push({ tail: "down", bubble: rect(left, crab.top - 11 - height, width, height) });
            }
            const top = crab.bottom - height - 3;
            list.push({ tail: "right", bubble: rect(crab.left - gap - width, top, width, height) });
            list.push({ tail: "left", bubble: rect(crab.right + gap, top, width, height) });
            for (const left of below ? across : []) {
                list.push({ tail: "up", bubble: rect(left, crab.bottom + hang + 11, width, height) });
            }
        }
        return list;
    }

    /**
     * Takes the best of some places. A place has the rectangles of the crab and the bubble, and perhaps
     * the card that the crab sits on.
     */
    settle(places, must) {
        const price = this.judge();
        const thing = this.thing() && box(this.thing());
        let best = null;
        let low = Infinity;
        for (const place of places) {
            const gap = thing ? gapOf(place.bubble, thing) : 0;
            if (gap > NEAR && !must) continue;
            const cost = price(place) + gap * 5 + (gap > NEAR ? 20000 : 0);
            if (cost < low) {
                low = cost;
                best = place;
            }
        }
        best ??= must ? (places[0] ?? null) : null;
        if (best) this.take(best);
        return best;
    }

    take({ crab, bubble, card, tail }) {
        const { mate } = this;
        if (card) {
            // In the page itself, so it moves with the card, and comes after it with the keyboard.
            const r = box(card);
            this.sitOn(card);
            mate.classList.add("is-on");
            mate.style.left = `${crab.left - r.left - card.clientLeft}px`;
            mate.style.top = `${crab.top - r.top - card.clientTop}px`;
        } else {
            mate.style.left = `${crab.left}px`;
            mate.style.bottom = `${innerHeight - crab.bottom}px`;
        }
        const { style, dataset } = this.bubble;
        style.width = `${bubble.width}px`;
        style.left = `${bubble.left - crab.left}px`;
        style.top = `${bubble.top - crab.top}px`;
        dataset.tail = tail;
        const isAlong = tail === "down" || tail === "up";
        const middle = crab.left + crab.width / 2 - bubble.left;
        style.setProperty("--tail", `${isAlong ? clamp(middle, 22, bubble.width - 22) : 30}px`);
    }

    sitOn(card) {
        this.getOff();
        this.card = card;
        card.classList.add("has-crab");
        card.append(this.mate);
    }

    /** Leaves the card, for wherever the companion puts it. */
    getOff() {
        this.card?.classList.remove("has-crab");
        this.card = null;
    }

    /** Free places in the column of the page, for when the card itself has no room. */
    freePlaces(sizes) {
        const width = this.stand.offsetWidth;
        const height = this.stand.offsetHeight;
        const main = box(document.querySelector("main"));
        const thing = this.thing() && box(this.thing());
        const list = [];
        for (let x = main.left; x + width <= Math.min(pageWidth() - 12, main.right + width + 24); x += 64) {
            for (let y = innerHeight - 10; y - height > ROOF; y -= 64) {
                const crab = rect(x, y - height, width, height);
                for (const place of this.bubblesAround(crab, sizes, { gap: 18 })) {
                    list.push({ ...place, crab, order: 4000 + (thing ? gapOf(place.bubble, thing) * 20 : 0) });
                }
            }
        }
        return list;
    }

    /** Standing on the upper edge of a card, at `x`, with the bubble around it. */
    onCard(card, r, x, sizes, order) {
        const width = this.stand.offsetWidth;
        const height = this.stand.offsetHeight;
        const crab = rect(x, r.top - height + 5, width, height);
        // The feet stand on the edge. On a small notice, that is the thing itself, which is fine.
        const reach = rect(x, crab.top, width, height - 12);
        return this.bubblesAround(crab, sizes, { gap: 16, below: card !== this.target }).map((place) => {
            const { tail, bubble } = place;
            const lifted = rect(bubble.left, bubble.top - 8, bubble.width, bubble.height);
            const isBeside = tail === "left" || tail === "right";
            return {
                tail,
                bubble: isBeside ? lifted : bubble,
                crab,
                reach,
                card,
                order: order + (tail === "up" ? 60 : 0),
            };
        });
    }

    /** Where it can stand along a card. */
    *along(r) {
        const width = this.stand.offsetWidth;
        for (let x = r.left + 8; x <= r.right - 8 - width; x += 24) yield x;
    }

    /**
     * Puts the crab and its bubble somewhere for an entrance. False if that is not free. With `must` it
     * stands somewhere in any case.
     */
    put(entrance, variation, must = IF_FREE) {
        if (phone.matches) {
            if (variation === "edge") return false;
            const side = entrance === "peek" ? variation.split("-").pop() : entrance === "pop" ? "left" : "";
            return this.sheet(side, must);
        }
        return this[entrance](variation, must);
    }

    peek(variation, must) {
        const card = this.cardOf(must);
        if (!card) return must && this.pop(variation, must);
        const r = box(card);
        const width = this.stand.offsetWidth;
        const height = this.stand.offsetHeight;
        const isSmall = card === this.target;
        const sizes = this.sizes(isSmall ? [344] : [304, 256]);
        const places = [];
        if (variation === "edge") {
            this.mate.classList.add("is-edge");
            // On the side of the card, turned a quarter: as wide as it was high.
            for (let y = r.top + 14; y + width <= r.bottom + 10; y += 20) {
                const crab = rect(r.right + 1, y, height, width);
                for (const place of this.bubblesAround(crab, sizes, { gap: 30 })) {
                    places.push({ ...place, crab, card, order: 40 });
                }
            }
        } else {
            const isLeft = variation.endsWith("left");
            const far = Math.max(0, r.width * (isLeft ? 0.62 : 0.4) - width);
            for (let x = 0; x <= far; x += 24) {
                const left = isLeft ? r.left + 18 + x : r.right - 18 - width - x;
                const crab = rect(left, r.top - height - 1, width, height);
                // The claws hang a little over the edge. On a small notice, that is the thing itself.
                const reach = rect(left, crab.top, width, isSmall ? height - 8 : height + 20);
                for (const place of this.bubblesAround(crab, sizes, { hang: 18, below: !isSmall, gap: 18 })) {
                    const { tail, bubble } = place;
                    const lifted = rect(bubble.left, bubble.top - 5, bubble.width, bubble.height);
                    places.push({
                        tail,
                        bubble: tail === "left" || tail === "right" ? lifted : bubble,
                        crab,
                        reach,
                        card,
                        order: x + (tail === "up" ? 60 : 0),
                    });
                }
            }
        }
        if (this.settle(places, must)) return true;
        this.mate.classList.remove("is-edge");
        // A card that is too low or too narrow for it.
        return must && places.length === 0 && this.pop(variation, must);
    }

    /** On the upper edge of the card where it happened. */
    pop(variation, must) {
        const card = this.cardOf(must);
        const sizes = this.sizes([304, 256]);
        const places = [];
        if (card) {
            const r = box(card);
            const thing = box(this.thing());
            const to = thing.left + thing.width / 2 - this.stand.offsetWidth / 2;
            for (const x of this.along(r)) places.push(...this.onCard(card, r, x, sizes, Math.abs(x - to)));
        }
        if (must || !card) places.push(...this.freePlaces(sizes));
        return Boolean(this.settle(places, must));
    }

    /** Along the upper edge of the card, from one end to a place near the thing. */
    walk(variation, must) {
        const card = this.cardOf(must);
        if (!card) return must && this.pop(variation, must);
        const r = box(card);
        const width = this.stand.offsetWidth;
        const sizes = this.sizes([304, 256]);
        const isLeft = variation.endsWith("left");
        const start = isLeft ? r.left + 6 : r.right - 6 - width;
        const places = [];
        for (const x of this.along(r)) {
            // Not right where it starts: then it would not walk.
            places.push(...this.onCard(card, r, x, sizes, Math.max(0, 120 - Math.abs(x - start)) * 20));
        }
        const place = this.settle(places, must);
        if (!place) return false;
        const { crab } = place;
        this.way = { start: start - crab.left, room: isLeft ? r.right - crab.right : crab.left - r.left };
        return true;
    }

    /** On a phone every entrance uses a small sheet at the bottom, never more than a third of the screen. */
    sheet(side, must) {
        const { mate, stand, bubble } = this;
        const third = innerHeight / 3;
        const height = () => bubble.offsetHeight + stand.offsetHeight;
        const floor = this.floor();
        mate.classList.add("is-sheet");
        mate.style.bottom = `${innerHeight - floor}px`;
        mate.classList.remove("is-tight", "is-full");
        if (height() > third) mate.classList.add("is-tight");
        if (height() > third) {
            if (!must) return false;
            mate.classList.add("is-full");
            bubble.style.maxHeight = `${Math.max(120, third - stand.offsetHeight)}px`;
        }
        const width = pageWidth() - 16;
        const top = floor - bubble.offsetHeight;
        const sheet = rect(8, top, width, bubble.offsetHeight);
        if (!must && this.judge()({ crab: sheet }) === Infinity) return false;
        const target = this.target && box(this.target);
        const feet = top - stand.offsetHeight;
        // Somebody asked for it: make room, so that the thing stays in view above the sheet.
        if (must && target && target.bottom + 14 > feet && target.top < sheet.bottom && target.top > 0) {
            scrollBy({ top: Math.min(target.top - 8, target.bottom + 14 - feet), behavior: "instant" });
        }
        // Along the edge of the sheet it takes the place where it covers the least.
        const crabWidth = stand.offsetWidth;
        const leftEnd = 14;
        const rightEnd = width - crabWidth - 18;
        const under = target ? target.left + target.width / 2 : width * 0.7;
        const first = {
            left: [leftEnd, leftEnd + 46],
            right: [rightEnd, rightEnd - 42],
            "": [clamp(under - 8 - crabWidth / 2, 8, width - crabWidth - 8)],
        }[side];
        const others = { left: [rightEnd], right: [leftEnd], "": [rightEnd, leftEnd] }[side];
        const price = this.judge();
        let best = first[0];
        let low = Infinity;
        for (const [order, left] of [...first, (width - crabWidth) / 2, ...others].entries()) {
            const cost = price({ crab: rect(8 + left, feet, crabWidth, stand.offsetHeight), order: order * 700 });
            if (cost < low) {
                low = cost;
                best = left;
            }
        }
        if (low === Infinity && !must) return false;
        stand.style.left = `${best}px`;
        return true;
    }

    /**
     * The resting place. On a wide screen it sits beside the last card, or below it, and scrolls with the
     * page. If that is further down, it looks over the edge of the window, at the column of the page.
     */
    putRest() {
        const { rest, seat } = this;
        const cards = phone.matches ? [] : [...document.querySelectorAll("main .k-card")].map(box).filter(isShown);
        const last = cards.pop();
        rest.classList.remove("is-free");
        for (const side of ["left", "top", "right", "bottom"]) rest.style[side] = "";
        if (last) {
            const width = seat.offsetWidth;
            const height = width * 0.646;
            const isBeside = last.right + 14 + width <= pageWidth() - 8;
            const feet = isBeside ? last.bottom : last.bottom + 10 + height;
            const left = isBeside ? last.right + 14 : last.right - width;
            rest.style.right = "auto";
            rest.style.left = `${left}px`;
            if (feet < innerHeight - 6 && feet - height > ROOF) {
                rest.classList.add("is-free");
                // From here on in the coordinates of what it scrolls with.
                rest.style.top = "0";
                rest.style.left = "0";
                const zero = box(rest);
                rest.style.top = `${feet - rest.offsetHeight - zero.top}px`;
                rest.style.left = `${left + width - rest.offsetWidth - zero.left}px`;
                return;
            }
        }
        rest.style.bottom = `${Math.max(0, innerHeight - this.floor() - 10)}px`;
    }

    /**
     * The title at the resting crab: beside it, below it or above it, where it lies on nothing that is
     * needed, and not on words if there is a better side. False if there is no such place.
     */
    putLabel() {
        const keep = this.untouchable();
        const words = phone.matches ? [] : this.others();
        const ways = phone.matches
            ? ["", "is-above", "is-above is-narrow"]
            : ["is-right", "", "is-below", "is-above", "is-above is-narrow"];
        let best = null;
        let low = Infinity;
        for (const [order, way] of ways.entries()) {
            this.label.className = `crab-label ${way}`;
            this.putRest();
            const r = box(this.label);
            const isInside = r.left >= 6 && r.right <= pageWidth() - 6 && r.top >= ROOF && r.bottom <= innerHeight - 4;
            if (!isInside || keep.some((other) => overlap(r, other) > 0)) continue;
            const cost = words.reduce((sum, { line, weight }) => sum + overlap(r, line) * weight, order * 50);
            if (cost < low) {
                low = cost;
                best = way;
            }
        }
        this.label.className = `crab-label ${best ?? ""}`;
        return best !== null;
    }
}
