// the fields of a login and which key each sits under: the index key for what you look up by, the session key for what you only need when using it
use crate::keys::KeyKind;

pub const FIELDS: [(&str, KeyKind); 6] = [
    ("title", KeyKind::Index),
    ("username", KeyKind::Index),
    ("url", KeyKind::Index),
    ("password", KeyKind::Session),
    ("totp", KeyKind::Session),
    ("notes", KeyKind::Session),
];
