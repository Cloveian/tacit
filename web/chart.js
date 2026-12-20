// the flow chart: dagre lays the boxes out, panzoom is the camera, svg arrows between boxes, a wavy outline on a running step
import { Graph, layout } from "./vendor/dagre/dagre.esm.js";
import Panzoom from "./vendor/panzoom/panzoom.es.js";
import { AvoidLib } from "./vendor/libavoid/index.js";

await AvoidLib.load();
const Avoid = AvoidLib.getInstance();

// the six flows and the boxes in each
const GROUPS = [
    ["Create the vault", ["password", "argon", "keys", "recovery", "table", "seals", "first-files"]],
    ["Save a login", ["login", "encrypted", "signed", "entry-file"]],
    ["What the relay sees", ["relay-files", "relay-login"]],
    ["Add a phone", ["phone-keys", "phone-sealed", "phone-signed", "table2"]],
    ["Open on the phone", ["phone-open", "phone-check", "phone-login"]],
    ["Use it", ["code"]],
];
// what feeds what, and what it carries (the colour): key, login, sync (to or from the relay), admin (signatures and the table)
// the vault keys, the recovery keys, the login and the phone's keys have nothing coming in, they're made fresh or typed
const FLOW = [
    ["password", "argon", "key"], ["argon", "table", "admin"], ["recovery", "table", "admin"], ["keys", "seals", "key"], ["recovery", "seals", "key"],
    ["table", "first-files", "sync"], ["seals", "first-files", "sync"],
    ["login", "encrypted", "login"], ["encrypted", "signed", "login"], ["signed", "entry-file", "sync"],
    ["first-files", "relay-files", "sync"], ["entry-file", "relay-files", "sync"], ["relay-files", "relay-login", "sync"],
    ["phone-keys", "phone-sealed", "key"], ["phone-keys", "table2", "admin"], ["phone-signed", "table2", "admin"],
    ["table2", "phone-open", "sync"], ["phone-sealed", "phone-open", "key"], ["phone-open", "phone-check", "key"],
    ["phone-check", "phone-login", "login"], ["phone-login", "code", "login"],
];
// something from a flow way back. they reach across the chart, so they're left out of the layout and drawn dotted
const USES = [["keys", "encrypted", "key"], ["keys", "phone-sealed", "key"], ["argon", "phone-signed", "admin"], ["recovery", "phone-signed", "admin"], ["relay-files", "phone-check", "sync"]];
const KINDS = ["key", "login", "sync", "admin"];

const $ = id => document.getElementById(id);
const viewport = $("viewport"), canvas = $("canvas"), svg = $("arrows");
// the top's height, for the css that gives the chart the rest of the screen
new ResizeObserver(([e]) => document.documentElement.style.setProperty("--top", `${e.target.offsetHeight}px`)).observe(document.querySelector("main.top"));
const SVG = "http://www.w3.org/2000/svg";

// a group's shaded area, round its boxes with room on top for its name
// px, TOP fits the header: 1.1rem padding and the 2.5rem shape
const PAD = 24, TOP = 62;
// each flow's number in its own Expressive shape, it spins while the run is in that flow
const BADGES = ["sunny", "flower", "soft-burst", "sided-cookie9", "leaf-clover4", "burst"];
const groups = GROUPS.map(([name], i) => {
    const el = document.createElement("div");
    el.className = "group";
    const badge = document.createElement("span");
    badge.className = `shape number ${BADGES[i]}`; // not .badge, that one is beercss's notification dot
    const n = document.createElement("span");
    n.textContent = i + 1;
    badge.append(n);
    el.append(badge, name);
    canvas.prepend(el);
    return el;
});

const place = (el, x, y, w, h) => Object.assign(el.style, { left: `${x}px`, top: `${y}px`, width: `${w}px`, height: `${h}px` });

// where each box went last layout, read from here so drawing never asks the page
const at = new Map();
function rect(id) {
    const { l, t, w, h } = at.get(id);
    return { l, t, r: l + w, b: t + h, x: l + w / 2, y: t + h / 2 };
}

// wide enough gaps for a few lines side by side
const MARGIN = 80, GAP = 90;
// each arrow's way through, canvas points
const routes = new Map();

function flowLayout(ids) {
    const g = new Graph();
    g.setGraph({ rankdir: "LR", nodesep: 70, ranksep: 120, marginx: PAD, marginy: PAD });
    g.setDefaultEdgeLabel(() => ({}));
    for (const id of ids) g.setNode(id, { width: $(id).offsetWidth, height: $(id).offsetHeight });
    for (const [a, b] of FLOW) if (ids.includes(a) && ids.includes(b)) g.setEdge(a, b);
    layout(g);
    return g;
}

// a flow's blocks into rows: as many as fit in `width`, always at least one
function rows(sizes, width) {
    const out = [[]];
    let used = 0;
    sizes.forEach((z, i) => {
        if (used && used + z.w > width) {
            out.push([]);
            used = 0;
        }
        out.at(-1).push(i);
        used += z.w + GAP;
    });
    return out;
}

// every arrow routed round the boxes, never under one: libavoid, orthagonal, with room kept round each box
let router = null;
function route() {
    router?.delete();
    router = new Avoid.Router(Avoid.RouterFlag.OrthogonalRouting);
    const P = Avoid.RoutingParameter, O = Avoid.RoutingOption;
    router.setRoutingParameter(P.shapeBufferDistance, 12);
    // lines that share a stretch get pushed this far apart, and sharing or crossing costs
    router.setRoutingParameter(P.idealNudgingDistance, 12);
    router.setRoutingParameter(P.segmentPenalty, 40);
    router.setRoutingParameter(P.crossingPenalty, 200);
    router.setRoutingParameter(P.fixedSharedPathPenalty, 100);
    for (const o of ["nudgeOrthogonalSegmentsConnectedToShapes", "nudgeSharedPathsWithCommonEndPoint", "nudgeOrthogonalTouchingColinearSegments", "performUnifyingNudgingPreprocessingStep", "penaliseOrthogonalSharedPathsAtConnEnds"]) {
        router.setRoutingOption(O[o], true);
    }
    const shape = new Map();
    for (const [id, r] of at) {
        const sh = router.addShape({ x: r.l, y: r.t, width: r.w, height: r.h });
        // three pins a side, the router picks. one way pins take one line each, so no two lines share an end
        for (const f of [.25, .5, .75]) {
            for (const [x, y, dir] of [[1, f, "ConnDirRight"], [0, f, "ConnDirLeft"], [f, 0, "ConnDirUp"], [f, 1, "ConnDirDown"]]) {
                sh.addPin({ classId: 1, x, y, directions: Avoid.ConnDirFlag[dir] });
            }
        }
        shape.set(id, sh);
    }
    const conns = [...FLOW, ...USES].map(([a, b]) => [`${a}>${b}`, router.addConnector({ shape: shape.get(a), pin: 1 }, { shape: shape.get(b), pin: 1 })]);
    router.processTransaction();
    routes.clear();
    for (const [key, c] of conns) routes.set(key, c.displayRoute());
}

// the canvas to a new size without the view jumping: panzoom scales round the canvas middle, and that middle moves with the size
function resize(w, h) {
    const [W, H, s, t] = [canvas.offsetWidth, canvas.offsetHeight, pz.getScale(), pz.getPan()];
    place(canvas, 0, 0, w, h);
    const k = 1 / s - 1;
    pz.pan(t.x + (W - w) / 2 * k, t.y + (H - h) / 2 * k, { animate: false, force: true });
}

// lays everything out again from the boxes' sizes right now. dagre does the inside of each flow, then the flows go in rows in story order, about as wide as the view is for its height, each row stretched to the widest so it's one rectangle
export function arrange() {
    const flows = GROUPS.map(([, ids]) => flowLayout(ids));
    const sizes = flows.map(g => ({ w: g.graph().width, h: g.graph().height + TOP }));
    const area = sizes.reduce((a, z) => a + (z.w + GAP) * (z.h + GAP), 0);
    const lines = rows(sizes, Math.sqrt(area * viewport.clientWidth / viewport.clientHeight));
    const lineW = lines.map(r => r.reduce((a, i) => a + sizes[i].w, 0) + GAP * (r.length - 1));
    const full = Math.max(...lineW);

    let y = MARGIN;
    lines.forEach((r, k) => {
        const h = Math.max(...r.map(i => sizes[i].h));
        const extra = (full - lineW[k]) / r.length;
        let x = MARGIN;
        for (const i of r) {
            const w = sizes[i].w + extra;
            place(groups[i], x, y, w, h);
            // the boxes in the middle of the stretched block
            const [ox, oy] = [x + extra / 2, y + TOP + (h - sizes[i].h) / 2];
            const g = flows[i];
            for (const id of GROUPS[i][1]) {
                const n = g.node(id);
                const [l, t] = [ox + n.x - n.width / 2, oy + n.y - n.height / 2];
                at.set(id, { l, t, w: n.width, h: n.height });
                Object.assign($(id).style, { left: `${l}px`, top: `${t}px` });
            }
            x += w + GAP;
        }
        y += h + GAP;
    });
    route();
    resize(full + 2 * MARGIN, y - GAP + MARGIN);
    shapes.clear();
    redraw();
}

// px. an outline swings less than an arrow, so the card still reads as a card
const WAVE_PX = 24, WAVE_AMP = 3, OUTLINE_AMP = 1.75;

// how many waves in a point at s sits. each piece of an outline (side or corner) gets a whole number of its own, so all four corners carry the same wave, one wavelength for the whole loop landed on every corner *dih*ferently
function wavesAt(s, pieces) {
    let done = 0;
    for (const len of pieces) {
        const n = Math.max(1, Math.round(len / WAVE_PX));
        if (s <= len) return done + s / len * n;
        s -= len;
        done += n;
    }
    return done;
}

// a path mesured once, every 3 px: the point, the normal, how far into the wave it is and how much it may swing.
// getPointAtLength is slow, a frame only does the sines. kept by d, emptied every layout
const shapes = new Map();
function shape(p, pieces) {
    const d = p.getAttribute("d");
    if (shapes.has(d)) return shapes.get(d);
    // an opening box makes a new outline every frame
    if (shapes.size > 200) shapes.clear();
    const closed = pieces !== null;
    const len = p.getTotalLength();
    const pts = [];
    for (let s = 0; s <= len; s += 3) pts.push([s, p.getPointAtLength(s)]);
    const out = pts.map(([s, c], i) => {
        const [a, b] = [pts[Math.max(i - 1, 0)][1], pts[Math.min(i + 1, pts.length - 1)][1]];
        const n = Math.hypot(b.x - a.x, b.y - a.y) || 1;
        // an arrow goes flat at both ends so the head still points true
        const taper = closed ? 1 : Math.min(1, s / 20, (len - s) / 20);
        return { x: c.x, y: c.y, nx: -(b.y - a.y) / n, ny: (b.x - a.x) / n, waves: closed ? wavesAt(s, pieces) : s / WAVE_PX, swing: (closed ? OUTLINE_AMP : WAVE_AMP) * taper };
    });
    const got = { pts: out, closed };
    shapes.set(d, got);
    return got;
}

// the path bent into a travelling wave at `phase`
function bend(p, sh, phase) {
    const d = sh.pts.map(q => {
        const off = q.swing * Math.sin(2 * Math.PI * q.waves - phase);
        return `${q.x + q.nx * off} ${q.y + q.ny * off}`;
    });
    p.setAttribute("d", `M${d.join("L")}${sh.closed ? "Z" : ""}`);
}

// a box's own outline, corners 28 px like the css
const FRAME_R = 28;
function frame(r) {
    const [x, y, w, h, k] = [r.l, r.t, r.r - r.l, r.b - r.t, FRAME_R];
    const d = `M${x + k} ${y}H${x + w - k}A${k} ${k} 0 0 1 ${x + w} ${y + k}V${y + h - k}A${k} ${k} 0 0 1 ${x + w - k} ${y + h}`
        + `H${x + k}A${k} ${k} 0 0 1 ${x} ${y + h - k}V${y + k}A${k} ${k} 0 0 1 ${x + k} ${y}Z`;
    // top, corner, right, corner, bottom, corner, left, corner, in the order d goes round
    const corner = Math.PI * k / 2;
    return { d, pieces: [w - 2 * k, corner, h - 2 * k, corner, w - 2 * k, corner, h - 2 * k, corner] };
}

const is = (id, c) => $(id).classList.contains(c);
const still = matchMedia("(prefers-reduced-motion: reduce)");

// a route's corners rounded off
const ROUND = 12;
function rounded(pts) {
    const unit = (a, b) => {
        const n = Math.hypot(b.x - a.x, b.y - a.y) || 1;
        return [(b.x - a.x) / n, (b.y - a.y) / n, n];
    };
    let d = `M${pts[0].x} ${pts[0].y}`;
    for (let i = 1; i < pts.length - 1; i++) {
        const [a, b, c] = [pts[i - 1], pts[i], pts[i + 1]];
        const [ux, uy, before] = unit(a, b), [vx, vy, after] = unit(b, c);
        const r = Math.min(ROUND, before / 2, after / 2);
        d += `L${b.x - ux * r} ${b.y - uy * r}Q${b.x} ${b.y} ${b.x + vx * r} ${b.y + vy * r}`;
    }
    return `${d}L${pts.at(-1).x} ${pts.at(-1).y}`;
}

function path(d, ...cls) {
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", d);
    p.classList.add(...cls);
    svg.append(p);
    return p;
}

// what's waving right now, [path, its shape]
let waving = [];

// the arrows and running outlines from scratch, only when a box changes state or the layout moves
function draw() {
    waving = [];
    // a flow's busy from its first box starting till its last one's done, the pauses between boxes too
    groups.forEach((el, i) => {
        const ids = GROUPS[i][1];
        const busy = ids.some(id => is(id, "running")) || (ids.some(id => is(id, "lit")) && !ids.every(id => is(id, "lit")));
        el.classList.toggle("active", busy);
    });
    // an arrowhead per colour
    svg.innerHTML = `<defs>${KINDS.map(k => `<marker id="head-${k}" class="${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 10 5 0 10z"/></marker>`).join("")}</defs>`;
    const shown = (from, to) => is(from, "lit") && (is(to, "lit") || is(to, "running"));
    const arrows = [
        ...FLOW.filter(([a, b]) => shown(a, b)).map(([a, b, kind]) => [b, kind, rounded(routes.get(`${a}>${b}`))]),
        ...USES.filter(([a, b]) => shown(a, b)).map(([a, b, kind]) => [b, `${kind} far${is(b, "running") ? " live" : ""}`, rounded(routes.get(`${a}>${b}`))]),
    ];
    for (const [to, kind, d] of arrows) {
        const p = path(d, ...kind.split(" "));
        p.setAttribute("marker-end", `url(#head-${kind.split(" ")[0]})`);
        if (is(to, "running") && !still.matches) waving.push([p, shape(p, null)]);
    }
    for (const el of canvas.querySelectorAll(".box.running, .box.live")) {
        // where the box is right now, it may still be opening
        const [l, t] = [el.offsetLeft, el.offsetTop];
        const f = frame({ l, t, r: l + el.offsetWidth, b: t + el.offsetHeight });
        const p = path(f.d, "frame");
        const css = getComputedStyle(el);
        p.style.stroke = css.getPropertyValue("--wave");
        p.style.fill = css.getPropertyValue("--fill");
        if (!still.matches) waving.push([p, shape(p, f.pieces)]);
    }
}

// redrawn now, then the waves move every frame for as long as something's running. `ms` redraws everything every frame that long too, for a box that's opening
let ticking = 0, until = 0;
function loop() {
    const now = performance.now();
    if (now < until) draw();
    for (const [p, sh] of waving) bend(p, sh, now / 120);
    ticking = waving.length || now < until ? requestAnimationFrame(loop) : 0;
}
export function redraw(ms = 0) {
    until = Math.max(until, performance.now() + ms);
    draw();
    if (!ticking && (waving.length || ms)) ticking = requestAnimationFrame(loop);
}

// the camera. follows the running step till you drag, scroll or zoom, then holds still till Focus is pressed
// glides over on the soft spring from style.css and settles
const pz = Panzoom(canvas, { canvas: true, minScale: 0.15, maxScale: 2, duration: 1100, easing: getComputedStyle(document.documentElement).getPropertyValue("--spring-soft").trim() || "ease-out" });
let following = true;
// the first fit not yet settled
let fresh = true;
const followButton = $("follow");
// the step it'd be on if it were following
let latest = null;
function setFollow(on) {
    following = on;
    if (!on) fresh = false;
    followButton.hidden = on;
}
viewport.addEventListener("wheel", e => { setFollow(false); pz.zoomWithWheel(e); });
canvas.addEventListener("panzoomstart", () => setFollow(false));

// puts canvas point x, y in the middle of the viewport at `scale`. panzoom's transform is scale() translate() round the canvas middle
function look(x, y, scale, animate = true) {
    const [W, H] = [canvas.offsetWidth, canvas.offsetHeight];
    const [vw, vh] = [viewport.clientWidth, viewport.clientHeight];
    pz.zoom(scale, { animate });
    pz.pan((vw / 2 - W / 2) / scale - x + W / 2, (vh / 2 - H / 2) / scale - y + H / 2, { animate });
}

// screen px kept clear round whatever the camera frames
// the bottom one clears the toolbar and the Focus button
const EDGE = 80, EDGE_BOTTOM = 140;
// the run's boxes in the order they light, so the camera can look ahead
let order = [];
export const plan = ids => { order = ids; };

// the canvas point that's at viewport point sx, sy right now (where it's headed, mid-glide)
function toCanvas(sx, sy) {
    const [W, H, s, t] = [canvas.offsetWidth, canvas.offsetHeight, pz.getScale(), pz.getPan()];
    return [(sx - W / 2) / s + W / 2 - t.x, (sy - H / 2) / s + H / 2 - t.y];
}

const union = (a, b) => ({ l: Math.min(a.l, b.l), t: Math.min(a.t, b.t), r: Math.max(a.r, b.r), b: Math.max(a.b, b.b) });

// the box and as many of the steps after it as fit on screen together, so the next few need no move
function ahead(id, roomW, roomH) {
    let u = rect(id);
    for (const next of order.slice(order.indexOf(id) + 1)) {
        const w = union(u, rect(next));
        if (w.r - w.l > roomW || w.b - w.t > roomH) break;
        u = w;
    }
    return u;
}

// moves only when the box isn't all on screen, and then only as far as it takes to get it and the next few in
export function focus(id) {
    latest = id;
    if (!following) return;
    const s = pz.getScale();
    const [vw, vh] = [viewport.clientWidth, viewport.clientHeight];
    const [l, t] = toCanvas(EDGE, EDGE), [r, b] = toCanvas(vw - EDGE, vh - EDGE_BOTTOM);
    const box = rect(id);
    if (box.l >= l && box.r <= r && box.t >= t && box.b <= b) return;
    const u = ahead(id, r - l, b - t);
    // too big for the view on its own, its top left goes in the corner
    const shift = (lo, hi, from, to, big) => big ? lo - from : lo < from ? lo - from : hi > to ? hi - to : 0;
    const dx = shift(u.l, u.r, l, r, box.r - box.l > r - l);
    const dy = shift(u.t, u.b, t, b, box.b - box.t > b - t);
    // the safe area sits a little above the view's middle, the bottom edge being bigger
    look((l + r) / 2 + dx, (t + b) / 2 + dy + (EDGE_BOTTOM - EDGE) / 2 / s, s);
}

// close enough to read, frameing the first box and what comes after it. once when a run starts
export function start(id) {
    fresh = false;
    latest = id;
    setFollow(true);
    const scale = 0.9;
    const [vw, vh] = [viewport.clientWidth, viewport.clientHeight];
    const u = ahead(id, (vw - 2 * EDGE) / scale, (vh - EDGE - EDGE_BOTTOM) / scale);
    look((u.l + u.r) / 2, (u.t + u.b) / 2 + (EDGE_BOTTOM - EDGE) / 2 / scale, scale);
}

// the view settles after load (fonts, the top's height), so the first fit is redone till a run starts or a hand moves it
new ResizeObserver(() => {
    if (fresh) overview(false);
}).observe(viewport);

export function overview(animate = true) {
    const [W, H] = [canvas.offsetWidth, canvas.offsetHeight];
    look(W / 2, H / 2, Math.min(viewport.clientWidth / W, viewport.clientHeight / H, 1) * 0.95, animate);
}

followButton.addEventListener("click", () => {
    setFollow(true);
    if (latest) look(rect(latest).x, rect(latest).y, pz.getScale());
});
// the whole chart once a run's done, unless the camera's been taken over
export function done() {
    if (following) overview();
}

$("fit").addEventListener("click", () => { setFollow(false); overview(); });
$("zoom-in").addEventListener("click", () => { setFollow(false); pz.zoomIn(); });
$("zoom-out").addEventListener("click", () => { setFollow(false); pz.zoomOut(); });
