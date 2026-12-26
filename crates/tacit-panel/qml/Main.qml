import QtQuick
import QtQuick.Window
import Tacit

Window {
    id: root
    width: 420
    height: 680
    minimumWidth: 320
    minimumHeight: 400
    visible: true
    title: "Tacit"
    color: Theme.color.surface

    property var items: JSON.parse(vault.items)
    property bool listed: false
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
        onItemsChanged: root.listed = true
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

    Item {
        id: bar
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: 16
        height: 48

        Text {
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            text: "Tacit"
            color: Theme.color.onSurface
            font.pixelSize: Theme.type.headlineSmall.size
            font.weight: Theme.type.headlineSmall.weight
        }
        PillButton {
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            text: "Lock"
            enabled: vault.state === "open"
            onClicked: vault.lock()
        }
    }

    // where tacitd stands, as a small shape and a line
    Row {
        id: chip
        anchors.left: parent.left
        anchors.top: bar.bottom
        anchors.leftMargin: 16
        anchors.topMargin: 4
        spacing: 8
        readonly property var look: ({
            open: [MaterialShape.Shape.Cookie9Sided, Theme.color.primary],
            locked: [MaterialShape.Shape.Square, Theme.color.outline],
            paused: [MaterialShape.Shape.Pill, Theme.color.tertiary],
        })[vault.state] ?? [MaterialShape.Shape.Triangle, Theme.color.error]
        MaterialShape {
            anchors.verticalCenter: parent.verticalCenter
            implicitSize: 14
            shape: chip.look[0]
            color: chip.look[1]
        }
        Text {
            anchors.verticalCenter: parent.verticalCenter
            color: Theme.color.onSurfaceVariant
            font.pixelSize: Theme.type.labelLarge.size
            font.weight: Theme.type.labelLarge.weight
            text: ({
                down: "tacitd isn't running",
                locked: "Locked",
                paused: "Paused for an admin command",
                open: vault.left >= 0 ? "Open, " + Math.ceil(vault.left / 60) + " min left" : "Open",
            })[vault.state] ?? vault.state
        }
    }

    Rectangle {
        id: search
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: chip.bottom
        anchors.margins: 16
        height: 56
        radius: height / 2
        color: Theme.color.surfaceContainerHigh
        Text {
            anchors.fill: input
            verticalAlignment: Text.AlignVCenter
            visible: input.text === ""
            text: "Search"
            color: Theme.color.onSurfaceVariant
            font.pixelSize: Theme.type.bodyLarge.size
        }
        TextInput {
            id: input
            anchors.fill: parent
            anchors.leftMargin: 24
            anchors.rightMargin: 24
            verticalAlignment: TextInput.AlignVCenter
            color: Theme.color.onSurface
            selectionColor: Theme.color.primaryContainer
            selectedTextColor: Theme.color.onPrimaryContainer
            font.pixelSize: Theme.type.bodyLarge.size
            onTextChanged: root.query = text
        }
    }

    Text {
        id: problem
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: search.bottom
        anchors.margins: 16
        visible: vault.problem !== ""
        height: visible ? implicitHeight : 0
        wrapMode: Text.Wrap
        color: Theme.color.error
        font.pixelSize: Theme.type.bodyMedium.size
        textFormat: Text.PlainText
        text: vault.problem
    }

    ListView {
        id: list
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: problem.bottom
        anchors.bottom: parent.bottom
        anchors.margins: 16
        anchors.topMargin: problem.visible ? 16 : 0
        clip: true
        spacing: 2
        visible: vault.state === "open" || vault.state === "locked"
        model: root.shown
        delegate: ItemRow {
            required property var modelData
            required property int index
            width: ListView.view.width
            title: modelData.title
            username: modelData.username
            passkey: modelData.kind === "passkey"
            topRadius: index === 0 ? Theme.corner.largeIncreased : Theme.corner.extraSmall
            bottomRadius: index === root.shown.length - 1 ? Theme.corner.largeIncreased : Theme.corner.extraSmall
        }
    }

    // the window before the first answer, and when there is nothing to list
    Column {
        anchors.centerIn: list
        spacing: 24
        visible: !list.visible || !root.listed || root.shown.length === 0
        MaterialLoadingIndicator {
            anchors.horizontalCenter: parent.horizontalCenter
            visible: !root.listed && list.visible
            implicitSize: 56
        }
        MaterialShape {
            anchors.horizontalCenter: parent.horizontalCenter
            visible: root.listed || !list.visible
            implicitSize: 96
            shape: vault.state === "down" ? MaterialShape.Shape.Boom
                 : vault.state === "paused" ? MaterialShape.Shape.Clover4Leaf : MaterialShape.Shape.Cookie12Sided
            color: vault.state === "down" ? Theme.color.errorContainer : Theme.color.secondaryContainer
        }
        Text {
            anchors.horizontalCenter: parent.horizontalCenter
            width: root.width - 64
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            color: Theme.color.onSurfaceVariant
            font.pixelSize: Theme.type.bodyLarge.size
            textFormat: Text.PlainText
            text: vault.state === "down" ? "tacitd isn't running. Start it with\nsystemctl --user start tacitd"
                : vault.state === "paused" ? "An admin command has the vault for a moment."
                : !root.listed ? ""
                : root.items.length === 0 ? "Nothing in the vault yet."
                : "Nothing matches \"" + root.query + "\"."
        }
    }
}
