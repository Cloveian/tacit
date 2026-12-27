use std::path::{Path, PathBuf};

use cxx_qt_build::{CxxQtBuilder, QmlFile, QmlModule};

// every .qml and .js under dir, subfolders too
fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            files(&p, out);
        } else if p.extension().is_some_and(|x| x == "qml" || x == "js") {
            out.push(p);
        }
    }
}

fn main() {
    let mut found = Vec::new();
    files(Path::new("qml"), &mut found);
    // read_dir order isn't fixed
    found.sort();
    println!("cargo::rerun-if-changed=qml");
    println!("cargo::rerun-if-changed=fonts");
    let qml = found.into_iter().map(|p| {
        let theme = p.file_name().is_some_and(|n| n == "Theme.qml");
        QmlFile::from(p).singleton(theme)
    });
    CxxQtBuilder::new_qml_module(QmlModule::new("Tacit").qml_files(qml))
        .qt_module("Quick")
        .qrc("fonts/fonts.qrc")
        .files(["src/vault.rs", "src/clip.rs", "src/colors.rs"])
        .cpp_file("src/clip.cpp")
        .build();
}
