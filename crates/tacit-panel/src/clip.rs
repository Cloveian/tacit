// the clipboard, set and cleared from Rust (clip.cpp)
#[cxx::bridge]
pub mod ffi {
    unsafe extern "C++" {
        include!("tacit-panel/src/clip.h");
        fn set_clipboard(text: &[u8], secret: bool);
        fn clear_clipboard_if_ours();
    }
}
