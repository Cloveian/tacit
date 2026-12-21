// runs the six flows through tacit-wasm and lights the boxes one after another
import { arrange, done, focus, overview, plan, redraw, start } from "./chart.js";

// the core, in worker.js. core("create", password) and so on hand back what the method does, as a promise
const waiting = new Map();
let asked = 0;
let worker, broken;
// some browsers throw right here, no onerror
try {
    worker = new Worker("worker.js", { type: "module" });
    worker.onmessage = ({ data: [id, out, err] }) => {
        const { yes, no } = waiting.get(id);
        waiting.delete(id);
        if (err) no(new Error(err));
        else yes(out);
    };
    // the worker itself didn't load (no module workers, a file missing), so nothing it was asked will answer
    worker.onerror = e => {
        broken = new Error(e.message || "the worker didn't load");
        for (const { no } of waiting.values()) no(broken);
        waiting.clear();
    };
} catch (e) {
    broken = e;
}
const core = (method, ...args) => broken ? Promise.reject(broken) : new Promise((yes, no) => {
    waiting.set(++asked, { yes, no });
    worker.postMessage([asked, method, args]);
});

// a step wiggles this long, then sits lit for the rest
const RUN_MS = 600;
const STEP_MS = 850;
const sleep = ms => new Promise(done => setTimeout(done, ms));

// long hex cut in the middle
const cut = (h, n = 24) => h.length > n ? `${h.slice(0, n / 2)}...${h.slice(-n / 2)}` : h;
// "tables/ab12...ef90"
const path = p => { const [dir, h] = p.split("/"); return `${dir}/${cut(h, 16)}`; };
const rows = (list, f) => list.map(f).join("\n");

function fill(id, text) {
    const box = document.getElementById(id);
    box.querySelector("pre").textContent = text;
    box.classList.replace("running", "lit") || box.classList.add("lit");
}

function run(id, camera = true) {
    document.getElementById(id).classList.add("running");
    if (camera) focus(id);
    // the box opens as it starts, the wavy outline follows it open
    redraw(600);
}

async function light(id, text) {
    run(id);
    await sleep(RUN_MS);
    fill(id, text);
    redraw();
    await sleep(STEP_MS - RUN_MS);
}

// hex inside the relay's decoded view, cut down so it fits
function shorten(v) {
    if (typeof v === "string") return v.startsWith("h'") ? `h'${cut(v.slice(2, -1), 16)}'` : v;
    if (Array.isArray(v)) return v.map(shorten);
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shorten(x)]));
    return v;
}

// the order the form has them in. the core hands a decrypted login back sorted by name
const FIELDS = ["title", "username", "url", "password", "totp", "notes"];
// every row sized to fit a card on one line, hex cut in the middle to make it
const keyRows = keys => rows(keys, k => `${k.kind.padEnd(12)} ${cut(k.key, 16)}`);
const sealRows = seals => rows(seals, s => `${s.key.padEnd(12)} -> ${s.to.padEnd(8)} ${cut(s.sealed, 12)}`);
const fieldRows = fields => rows(fields, ([k, v]) => `${k.padEnd(9)} ${cut(v, 26)}`);
// 24 words as 4 lines of 6
function wordRows(w) {
    const words = w.split(" "), out = [];
    for (let i = 0; i < words.length; i += 6) out.push(`  ${words.slice(i, i + 6).join(" ")}`);
    return out.join("\n");
}

// the decoded login one fact a line: the envelope, then each field's name, key and epoch with what's sealed under it
function relayView(login) {
    const { vals, ...rest } = shorten(login);
    const head = rows(Object.entries(rest), ([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`);
    const one = v => [
        `  ${v.f}, key ${v.k}, epoch ${v.ep}`,
        `    vv ${v.vv.map(([d, n]) => `${d} ${n}`).join(", ")}`,
        ...Object.entries(v.ct).map(([k, x]) => `    ${k} ${x}`),
    ].join("\n");
    return `${head}\nvals:\n${rows(vals, one)}`;
}

// each flow does its work straight away and hands back its steps, [box, what it shows], played later
async function create(given) {
    const t0 = performance.now();
    const made = JSON.parse(await core("create", given.vault));
    const secs = ((performance.now() - t0) / 1000).toFixed(1);
    const a = made.argon;
    return [
        ["password", given.vault],
        ["argon", `memory ${a.memory_mib} MiB, ${a.passes} passes\nsalt ${a.salt}\nsetup took ${secs} s`],
        ["keys", keyRows(made.keys)],
        ["recovery", rows(made.recovery_keys, (w, i) => `key ${i + 1}\n${wordRows(w)}`) + `\n\nall ${made.shares_needed} needed: password + key 1 + key 2`],
        ["table", `${path(made.table.file)}\ndevices: ${made.table.devices.map(d => cut(d, 8)).join(", ")} (this laptop)\nsigners: ${made.signers.join(", ")}`],
        ["seals", sealRows(made.seals)],
        ["first-files", rows([made.table.file, ...made.seals.map(s => s.file)], path)],
    ];
}

async function save(given) {
    const s = JSON.parse(await core("save", given.title, given.username, given.password, given.totp));
    return [
        ["login", fieldRows(s.fields.map(f => [f.name, f.plain]))],
        ["encrypted", rows(s.fields, f => `${f.name.padEnd(9)} ${(f.key + " key").padEnd(11)} ${cut(f.sealed, 16)}`)],
        ["signed", `counter ${s.counter}\nsignature ${cut(s.signature, 24)}`],
        ["entry-file", `${path(s.file)}\n${s.bytes} bytes`],
    ];
}

async function relay() {
    const r = JSON.parse(await core("relay"));
    return [
        ["relay-files", rows(r.files, f => `${path(f.path).padEnd(28)} ${f.bytes} bytes`)],
        ["relay-login", relayView(r.login)],
    ];
}

async function addPhone() {
    const p = JSON.parse(await core("add_phone"));
    return [
        ["phone-keys", `device ${cut(p.phone, 16)}\nslot key (public)    ${cut(p.slot_key, 16)}\nsigning key (public) ${cut(p.sign_key, 16)}`],
        ["phone-sealed", sealRows(p.seals)],
        ["phone-signed", rows(p.signatures, s => `${s.by.padEnd(15)} ${cut(s.sig, 16)}`)],
        ["table2", `${path(p.table.file)}\nversion ${p.table.ver}\ndevices: ${p.table.devices.map(d => cut(d, 8)).join(", ")}`],
    ];
}

async function openPhone() {
    const o = JSON.parse(await core("open_on_phone"));
    return [
        ["phone-open", `${o.opened.seals} seals opened\n${keyRows(o.opened.keys)}\nsame keys as the laptop: ${o.opened.same_as_laptop ? "yes" : "no"}`],
        ["phone-check", rows(o.entries, e => `${path(e.file)}\nsignature ${e.signature_ok ? "ok" : "bad"}, ${e.result}`)],
        ["phone-login", o.logins.map(l => fieldRows(FIELDS.filter(f => f in l).map(f => [f, l[f]]))).join("\n\n")],
    ];
}

// the code box, every second
let ticker;
let shown = "";
function tick() {
    const once = async () => {
        try {
            const c = JSON.parse(await core("code", Date.now() / 1000));
            shown = c.code;
            fill("code", `${c.code.slice(0, 3)} ${c.code.slice(3)}\nnext one in ${c.remaining} s`);
        } catch (e) {
            clearInterval(ticker);
            fill("code", String(e.message ?? e));
        }
    };
    ticker = setInterval(once, 1000);
    return once();
}

// every box laid out at the size it'll have with its value, then emptied again, so the run plays into room that's already there
// a box is only as tall as its title and description till its step runs, --full and --short are its two heights for the css
function size(steps) {
    for (const [id, text] of steps) {
        const box = document.getElementById(id);
        box.style.removeProperty("--full");
        box.style.removeProperty("--short");
        box.querySelector("pre").textContent = text;
    }
    arrange();
    for (const [id] of steps) {
        const box = document.getElementById(id);
        box.style.setProperty("--full", `${box.offsetHeight}px`);
        box.querySelector("pre").textContent = "";
        box.classList.add("measuring");
        box.style.setProperty("--short", `${box.offsetHeight}px`);
        box.classList.remove("measuring");
    }
}

// copies the code without its space, the icon a tick for a moment
const copy = document.querySelector("#code .copy");
copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(shown);
    copy.querySelector("i").textContent = "check";
    setTimeout(() => { copy.querySelector("i").textContent = "content_copy"; }, 1500);
});

const form = document.getElementById("given");
const button = document.getElementById("run");
const status = document.getElementById("status");

form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const given = Object.fromEntries(new FormData(form));
    button.disabled = true;
    button.classList.add("going");
    status.textContent = "";
    clearInterval(ticker);
    // the last run's layout stays up till this one's sizes are known, so it only changes once
    for (const b of document.querySelectorAll(".box")) {
        b.classList.remove("lit", "running", "live");
        b.querySelector("pre").textContent = "";
    }
    scrollTo({ top: 0, behavior: "smooth" });
    try {
        await core("new");
        // the real wait, Argon2id at 256 MiB in the worker. the camera holds still till the layout is final
        fill("password", given.vault);
        document.querySelector("#argon pre").innerHTML = '<span class="busy"><span class="shape loading-indicator"></span>stretching, 256 MiB of memory...</span>';
        run("argon", false);
        const steps = [...await create(given), ...await save(given), ...await relay(), ...await addPhone(), ...await openPhone()];
        size([...steps, ["code", "000 000\nnext one in 30 s"]]);
        // the password and the stretch already happened for real, the rest plays
        const [typed, stretched, ...rest] = steps;
        fill(...typed);
        fill(...stretched);
        plan([...steps.map(([id]) => id), "code"]);
        start("password");
        for (const [id, text] of rest) await light(id, text);
        // the code's a step like the others, then it keeps ticking. a few seconds on it before the whole chart
        run("code");
        await sleep(RUN_MS);
        await tick();
        // it keeps changing, so it keeps a wave round it
        document.getElementById("code").classList.add("live");
        redraw();
        await sleep(4000);
        done();
    } catch (e) {
        status.textContent = String(e.message ?? e);
    }
    button.classList.remove("going");
    button.disabled = false;
});

// room for each value before the first run, about as many lines as it'll get, so a first run plays into cards that fit
const LINES = {
    password: 1, argon: 3, keys: 4, recovery: 12, table: 3, seals: 7, "first-files": 8,
    login: 4, encrypted: 4, signed: 2, "entry-file": 2, "relay-files": 9, "relay-login": 29,
    "phone-keys": 3, "phone-sealed": 3, "phone-signed": 3, table2: 3,
    "phone-open": 5, "phone-check": 2, "phone-login": 4, code: 2,
};
size(Object.entries(LINES).map(([id, n]) => [id, Array(n).fill("\u00a0").join("\n")]));
overview(false);
// a stalled download never fails
const slow = setTimeout(() => status.textContent = "The Tacit core is taking a while to load...", 15000);
try {
    await core("new");
    status.textContent = "";
    button.disabled = false;
} catch (e) {
    status.textContent = `The Tacit core didn't start (${e.message ?? e}). Reloading might help, and it needs a recent Firefox, Chrome or Safari.`;
}
clearTimeout(slow);
