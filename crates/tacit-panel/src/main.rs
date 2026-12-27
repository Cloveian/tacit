// tacit-panel: a window over tacitd's socket. Qt cant wipe what it drew, so a secret only reaches it when the user asks to see one
mod clip;
mod colors;
mod vault;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QUrl};

fn main() {
    // a shown password stays in its memory till reused, so undumpable like tacitd
    // SAFETY: prctl with PR_SET_DUMPABLE takes plain integers
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        eprintln!("tacit-panel: couldn't make itself undumpable");
        std::process::exit(1);
    }
    // software rendering unless the user picked a backend: a few MB of its own, no GPU driver mapped in
    if std::env::var_os("QT_QUICK_BACKEND").is_none() {
        // SAFETY: nothing else runs yet, Qt starts below
        unsafe { std::env::set_var("QT_QUICK_BACKEND", "software") };
    }
    let mut app = QGuiApplication::new();
    let mut engine = QQmlApplicationEngine::new();
    if let Some(mut engine) = engine.as_mut() {
        // or exec would wait forever with no window
        engine
            .as_mut()
            .on_object_creation_failed(|_, _| {
                eprintln!("tacit-panel: the window's QML didn't load");
                std::process::exit(1);
            })
            .release();
        engine.load(&QUrl::from("qrc:/qt/qml/Tacit/qml/Main.qml"));
    }
    if let Some(app) = app.as_mut() {
        app.exec();
    }
}
