// page colour, an M3 scheme from one seed colour (beercss + material-dynamic-colors), light or dark like the system
import "./vendor/material-dynamic-colors/material-dynamic-colors.min.js";
import { ui } from "./vendor/beercss/beer.min.js";

// pastel blue. lavender came out as the stock M3 purple
const DEFAULT = "#a8c8ff";
const picker = document.getElementById("seed");

function use(seed) {
    ui("theme", seed);
    picker.value = seed;
}
// one that was picked, kept per browser
function pick(seed) {
    use(seed);
    try { localStorage.setItem("colour", seed); } catch { } // storage blocked, just not kept
}

ui("mode", "auto");
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => ui("mode", "auto"));
for (const b of document.querySelectorAll(".swatch[data-seed]")) {
    b.style.background = b.dataset.seed;
    b.addEventListener("click", () => pick(b.dataset.seed));
}
picker.addEventListener("input", () => pick(picker.value));

let saved = null;
try { saved = localStorage.getItem("colour"); } catch { }
use(/^#[0-9a-f]{6}$/i.test(saved ?? "") ? saved : DEFAULT);
