#pragma once
#include "rust/cxx.h"

// the clipboard through Qt, from the Rust side, so what goes on it never passes through QML
void set_clipboard(rust::Slice<const uint8_t> text, bool secret);
void clear_clipboard_if_ours();
