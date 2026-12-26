use cxx_qt_build::{CxxQtBuilder, QmlModule};

fn main() {
    CxxQtBuilder::new_qml_module(QmlModule::new("Tacit").qml_files(["qml/Main.qml"]))
        .qt_module("Quick")
        .files(["src/vault.rs"])
        .build();
}
