// tacit-core for the flow chart page, each call hands back one flow's values as JSON text
use wasm_bindgen::prelude::*;

mod flows;

#[wasm_bindgen]
#[derive(Default)]
pub struct Tacit(Option<flows::Demo>);

fn js(r: flows::Res<serde_json::Value>) -> Result<String, JsError> {
    r.map(|v| v.to_string())
        .map_err(|e| JsError::new(&e.to_string()))
}

impl Tacit {
    fn demo(&mut self) -> Result<&mut flows::Demo, JsError> {
        self.0
            .as_mut()
            .ok_or_else(|| JsError::new("create the vault first"))
    }
}

#[wasm_bindgen]
impl Tacit {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Tacit {
        Tacit(None)
    }

    // a new vault every time, the old one is dropped
    pub fn create(&mut self, password: &str) -> Result<String, JsError> {
        let (d, out) = flows::Demo::create(password).map_err(|e| JsError::new(&e.to_string()))?;
        self.0 = Some(d);
        Ok(out.to_string())
    }

    pub fn save(
        &mut self,
        title: &str,
        username: &str,
        password: &str,
        totp: &str,
    ) -> Result<String, JsError> {
        let given = [
            ("title", title),
            ("username", username),
            ("password", password),
            ("totp", totp),
        ];
        js(self.demo()?.save(&given))
    }

    pub fn relay(&mut self) -> Result<String, JsError> {
        js(self.demo()?.relay())
    }

    pub fn add_phone(&mut self) -> Result<String, JsError> {
        js(self.demo()?.add_phone())
    }

    pub fn open_on_phone(&mut self) -> Result<String, JsError> {
        js(self.demo()?.open_on_phone())
    }

    // unix seconds, Date.now() / 1000 from the page
    pub fn code(&mut self, now: f64) -> Result<String, JsError> {
        js(self.demo()?.code(now as u64))
    }
}
