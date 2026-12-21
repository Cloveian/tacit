// the core off the page's thread, so Argon2id's couple of seconds don't freeze the page. [id, method, args] in, [id, result, error] out
import init, { Tacit } from "./pkg/tacit_wasm.js";

const ready = init();
let t = null;

onmessage = async ({ data: [id, method, args] }) => {
    try {
        // a core that couldn't start fails every call with why
        await ready;
        if (method === "new") {
            t?.free();
            t = new Tacit();
            postMessage([id, null]);
        } else {
            postMessage([id, t[method](...args)]);
        }
    } catch (e) {
        postMessage([id, null, String(e.message ?? e)]);
    }
};
