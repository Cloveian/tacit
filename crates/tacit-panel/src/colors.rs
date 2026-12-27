// the window's colours: the desktop's own Material scheme if it has one, else a scheme from its accent colour, else from Tacit's seed
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;

use cxx_qt::Threading;
use cxx_qt_lib::QString;
use material_colors::color::Argb;
use material_colors::scheme::Scheme;
use material_colors::theme::ThemeBuilder;
use serde_json::{Map, Value, json};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        // {"light": {...}, "dark": {...}}, each role to "#rrggbb" under matugen's names (on_primary_container)
        #[qproperty(QString, scheme)]
        // "dark", "light", or "" when the desktop doesn't say
        #[qproperty(QString, mode)]
        type Colors = super::ColorsRust;

        // reads the desktop again
        #[qinvokable]
        fn reload(self: Pin<&mut Colors>);
    }

    impl cxx_qt::Threading for Colors {}
}

// the web demo's seed, a pastel blue
const SEED: Argb = Argb::new(255, 0xa8, 0xc8, 0xff);

// what Theme.qml reads. a desktop scheme missing one of them is only used for its primary, as a seed
const ROLES: [&str; 30] = [
    "primary",
    "on_primary",
    "primary_container",
    "on_primary_container",
    "secondary",
    "on_secondary",
    "secondary_container",
    "on_secondary_container",
    "tertiary",
    "on_tertiary",
    "tertiary_container",
    "on_tertiary_container",
    "error",
    "on_error",
    "error_container",
    "on_error_container",
    "surface",
    "on_surface",
    "on_surface_variant",
    "surface_container_lowest",
    "surface_container_low",
    "surface_container",
    "surface_container_high",
    "surface_container_highest",
    "outline",
    "outline_variant",
    "inverse_surface",
    "inverse_on_surface",
    "inverse_primary",
    "scrim",
];

pub struct ColorsRust {
    scheme: QString,
    mode: QString,
}

impl Default for ColorsRust {
    // read before the window shows, or its first frame is in the wrong colours
    fn default() -> Self {
        let (scheme, mode) = read();
        Self {
            scheme: QString::from(&scheme),
            mode: QString::from(mode),
        }
    }
}

impl qobject::Colors {
    fn reload(self: Pin<&mut Self>) {
        let qt = self.qt_thread();
        // gdbus can take its whole timeout when the portal hangs
        std::thread::spawn(move || {
            let (scheme, mode) = read();
            let _ = qt.queue(move |mut c| {
                c.as_mut().set_scheme(QString::from(&scheme));
                c.as_mut().set_mode(QString::from(mode));
            });
        });
    }
}

fn read() -> (String, &'static str) {
    let ii = ii_file();
    if let Some(s) = ii.as_ref().and_then(ii_scheme) {
        // the desktop's scheme is already the one for its mode
        let mode = if dark_surface(&s) { "dark" } else { "light" };
        return (json!({ "light": s, "dark": s }).to_string(), mode);
    }
    let ii_primary = || hex(ii.as_ref()?.get("primary")?.as_str()?);
    let seed = accent().or_else(ii_primary).unwrap_or(SEED);
    let theme = ThemeBuilder::with_source(seed).build();
    let scheme = json!({ "light": roles(theme.schemes.light), "dark": roles(theme.schemes.dark) });
    (scheme.to_string(), portal_mode())
}

fn roles(s: Scheme) -> Map<String, Value> {
    s.into_iter()
        .map(|(k, v)| (k, Value::String(v.to_hex_with_pound())))
        .collect()
}

// end-4's illogical-impulse writes the scheme matugen made from the wallpaper here
fn ii_path() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(state.join("quickshell/user/generated/colors.json"))
}

fn ii_file() -> Option<Map<String, Value>> {
    let text = std::fs::read_to_string(ii_path()?).ok()?;
    match serde_json::from_str(&text).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

fn ii_scheme(all: &Map<String, Value>) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    for role in ROLES {
        let v = all.get(role)?.as_str()?;
        hex(v)?;
        out.insert(role.to_string(), Value::String(v.to_string()));
    }
    Some(out)
}

fn hex(s: &str) -> Option<Argb> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    h.parse().ok()
}

fn dark_surface(m: &Map<String, Value>) -> bool {
    let Some(c) = m.get("surface").and_then(Value::as_str).and_then(hex) else {
        return false;
    };
    // Rec. 709 luma is plenty to tell a dark surface from a light one
    u32::from(c.red) * 2126 + u32::from(c.green) * 7152 + u32::from(c.blue) * 722 < 128 * 10000
}

// a setting from the XDG settings portal, as gdbus prints it: (<uint32 1>,)
fn portal(key: &str) -> Option<String> {
    let out = Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "1",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
            "org.freedesktop.portal.Settings.ReadOne",
            "org.freedesktop.appearance",
            key,
        ])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

// 1 is dark, 2 light, 0 no preference
fn portal_mode() -> &'static str {
    match portal("color-scheme").as_deref().map(str::trim) {
        Some("(<uint32 1>,)") => "dark",
        Some("(<uint32 2>,)") => "light",
        _ => "",
    }
}

// GNOME 47 and Plasma 6 give it as three doubles in 0..1, anything outside means none was picked: (<(0.2, 0.4, 0.8)>,)
fn accent() -> Option<Argb> {
    let text = portal("accent-color")?;
    let inner = text.trim().strip_prefix("(<(")?.strip_suffix(")>,)")?;
    let parts: Vec<f64> = inner
        .split(',')
        .map(|p| p.trim().parse::<f64>())
        .collect::<Result<_, _>>()
        .ok()?;
    let [r, g, b] = parts[..] else {
        return None;
    };
    let byte = |x: f64| (0.0..=1.0).contains(&x).then(|| (x * 255.0).round() as u8);
    Some(Argb::new(255, byte(r)?, byte(g)?, byte(b)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_gives_every_role_in_both_modes() {
        let theme = ThemeBuilder::with_source(SEED).build();
        for scheme in [roles(theme.schemes.light), roles(theme.schemes.dark)] {
            for role in ROLES {
                let v = scheme.get(role).and_then(Value::as_str);
                assert!(v.and_then(hex).is_some(), "{role}: {v:?}");
            }
        }
    }

    #[test]
    fn only_plain_six_digit_hex_is_a_colour() {
        assert_eq!(hex("#a8c8ff"), Some(SEED));
        for bad in ["a8c8ff", "#a8c8f", "#a8c8ffff", "#a8c8fg", "#ａ8c8ff"] {
            assert_eq!(hex(bad), None, "{bad}");
        }
    }
}
