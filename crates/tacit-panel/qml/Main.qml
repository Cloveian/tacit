import QtQuick
import QtQuick.Window
import Tacit

Window {
    id: root
    width: 420
    height: 640
    visible: true
    title: "Tacit"
    color: "#fef7ff"

    property var items: JSON.parse(vault.items)
    property string query: ""
    property string was: "down"
    property var shown: items.filter(i => query === ""
        || i.title.toLowerCase().includes(query.toLowerCase())
        || i.username.toLowerCase().includes(query.toLowerCase()))

    Vault {
        id: vault
        Component.onCompleted: status()
        // list is logged and can ask for the PIN, and after a lock it would open the vault again
        onStateChanged: {
            if (state === "open" || (state === "locked" && root.was !== "open"))
                refresh()
            root.was = state
        }
    }

    Timer {
        interval: 1500
        running: vault.shot !== ""
        onTriggered: root.contentItem.grabToImage(r => { r.saveToFile(vault.shot); Qt.quit() })
    }

    // status isn't logged by tacitd, so it can be asked often
    Timer {
        interval: 2000
        running: true
        repeat: true
        onTriggered: vault.status()
    }

    Column {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 12

        Row {
            width: parent.width
            spacing: 8
            Text {
                width: parent.width - lockButton.width - 8
                anchors.verticalCenter: parent.verticalCenter
                font.pixelSize: 16
                color: "#1d1b20"
                text: ({
                    down: "tacitd isn't running",
                    locked: "Locked",
                    paused: "Paused for an admin command",
                    open: vault.left >= 0 ? "Open, " + Math.ceil(vault.left / 60) + " min left" : "Open",
                })[vault.state] ?? vault.state
            }
            Rectangle {
                id: lockButton
                width: 72
                height: 36
                radius: 18
                color: "#6750a4"
                opacity: vault.state === "open" ? 1 : 0.4
                Text { anchors.centerIn: parent; text: "Lock"; color: "white" }
                MouseArea { anchors.fill: parent; enabled: vault.state === "open"; onClicked: vault.lock() }
            }
        }

        Rectangle {
            width: parent.width
            height: 44
            radius: 22
            color: "#ece6f0"
            TextInput {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                verticalAlignment: TextInput.AlignVCenter
                font.pixelSize: 15
                onTextChanged: root.query = text
            }
        }

        Text {
            visible: vault.problem !== ""
            width: parent.width
            wrapMode: Text.Wrap
            color: "#b3261e"
            text: vault.problem
        }

        ListView {
            width: parent.width
            height: parent.height - y
            clip: true
            spacing: 4
            model: root.shown
            delegate: Rectangle {
                required property var modelData
                width: ListView.view.width
                height: 60
                radius: 16
                color: "#f3edf7"
                Column {
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: 16
                    Text { text: modelData.title + (modelData.kind === "passkey" ? "  (passkey)" : ""); font.pixelSize: 15; color: "#1d1b20" }
                    Text { text: modelData.username; font.pixelSize: 13; color: "#49454f"; visible: text !== "" }
                }
            }
        }
    }
}
