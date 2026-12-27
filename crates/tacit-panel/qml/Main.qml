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
    // a new wallpaper or accent colour shows the next time the window comes to the front
    onActiveChanged: if (active) Colors.reload()

    property var items: JSON.parse(vault.items)
    property bool listed: false
    property string query: ""
    property string was: "down"
    property string openId: ""
    // Date.now() when the code shown runs out
    property real codeUntil: 0
    property var shown: items.filter(i => query === ""
        || i.title.toLowerCase().includes(query.toLowerCase())
        || i.username.toLowerCase().includes(query.toLowerCase()))

    // the window's colour again, so a picture of the content has it too
    Rectangle {
        anchors.fill: parent
        color: Theme.color.surface
    }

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
        onCopied: clipboard.restart()
        onNoticeChanged: if (notice !== "") noticeTimer.restart()
        onRevealedChanged: if (revealed !== "") hider.restart()
        onCodeChanged: {
            if (code === "")
                return
            root.codeUntil = Date.now() + code_left * 1000
            codeGone.interval = Math.max(1, code_left * 1000)
            codeGone.restart()
        }
    }

    // window level, a row scrolled or searched away takes its timers with it
    Timer {
        id: clipboard
        interval: 30000
        onTriggered: vault.clear_clipboard()
    }

    Timer {
        id: hider
        interval: 30000
        onTriggered: vault.hide()
    }

    Timer {
        id: codeGone
        onTriggered: vault.code = ""
    }

    Timer {
        id: noticeTimer
        interval: 4000
        onTriggered: vault.notice = ""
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

    // the top, a big rounded tonal panel like the web demo's: the name, where tacitd stands, the search
    Rectangle {
        id: top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: 12
        height: topColumn.implicitHeight + 32
        radius: Theme.corner.extraLargeIncreased
        color: Theme.color.surface_container_low

        Column {
            id: topColumn
            x: 16
            y: 16
            width: parent.width - 32
            spacing: 14

            Item {
                width: parent.width
                height: 48
                Text {
                    anchors.left: parent.left
                    anchors.leftMargin: 4
                    anchors.verticalCenter: parent.verticalCenter
                    text: "Tacit"
                    color: Theme.color.on_surface
                    font.pixelSize: Theme.type.headlineMediumEmphasized.size
                    font.weight: Theme.type.headlineMediumEmphasized.weight
                }
                Row {
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 8
                    IconButton {
                        icon: "info"
                        label: "About"
                        onClicked: about.shown = true
                    }
                    PillButton {
                        anchors.verticalCenter: parent.verticalCenter
                        implicitHeight: 48
                        icon: "lock"
                        text: "Lock"
                        fill: Theme.color.primary
                        ink: Theme.color.on_primary
                        enabled: vault.state === "open"
                        onClicked: vault.lock()
                    }
                }
            }

            // where tacitd stands, the shape turns while an action waits on tacitd or while paused
            Rectangle {
                id: chip
                readonly property var look: ({
                    open: ["lock_open", MaterialShape.Shape.Cookie9Sided, Theme.color.primary, Theme.color.on_primary,
                           Theme.color.primary_container, Theme.color.on_primary_container],
                    locked: ["lock", MaterialShape.Shape.Cookie4Sided, Theme.color.secondary, Theme.color.on_secondary,
                             Theme.color.secondary_container, Theme.color.on_secondary_container],
                    paused: ["hourglass_top", MaterialShape.Shape.Clover4Leaf, Theme.color.tertiary, Theme.color.on_tertiary,
                             Theme.color.tertiary_container, Theme.color.on_tertiary_container],
                })[vault.state] ?? ["power_off", MaterialShape.Shape.SoftBurst, Theme.color.error, Theme.color.on_error,
                                    Theme.color.error_container, Theme.color.on_error_container]
                width: chipRow.implicitWidth + 20
                height: 40
                radius: height / 2
                color: look[4]
                Behavior on color { ColorAnimation { duration: Theme.motion.defaultEffectsMs } }
                Row {
                    id: chipRow
                    x: 6
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: 8
                    LiveShape {
                        size: 28
                        shape: chip.look[1]
                        color: chip.look[2]
                        live: vault.busy !== "" || vault.state === "paused"
                        Icon {
                            anchors.centerIn: parent
                            name: chip.look[0]
                            size: 17
                            color: chip.look[3]
                        }
                    }
                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        color: chip.look[5]
                        font.pixelSize: Theme.type.labelLargeEmphasized.size
                        font.weight: Theme.type.labelLargeEmphasized.weight
                        text: ({
                            down: "tacitd isn't running",
                            locked: "Locked",
                            paused: "Paused for an admin command",
                            open: vault.left >= 0 ? "Open, " + Math.ceil(vault.left / 60) + " min left" : "Open",
                        })[vault.state] ?? vault.state
                    }
                }
            }

            Rectangle {
                id: search
                width: parent.width
                height: 56
                radius: height / 2
                color: Theme.color.surface_container_highest
                Icon {
                    id: searchIcon
                    anchors.left: parent.left
                    anchors.leftMargin: 18
                    anchors.verticalCenter: parent.verticalCenter
                    name: "search"
                    color: Theme.color.on_surface_variant
                }
                Text {
                    anchors.fill: input
                    verticalAlignment: Text.AlignVCenter
                    visible: input.text === ""
                    text: "Search"
                    color: Theme.color.on_surface_variant
                    font.pixelSize: Theme.type.bodyLarge.size
                }
                TextInput {
                    id: input
                    anchors.left: searchIcon.right
                    anchors.right: clearSearch.visible ? clearSearch.left : parent.right
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    anchors.leftMargin: 12
                    anchors.rightMargin: clearSearch.visible ? 4 : 24
                    verticalAlignment: TextInput.AlignVCenter
                    color: Theme.color.on_surface
                    selectionColor: Theme.color.primary_container
                    selectedTextColor: Theme.color.on_primary_container
                    font.pixelSize: Theme.type.bodyLarge.size
                    clip: true
                    onTextChanged: root.query = text
                }
                IconButton {
                    id: clearSearch
                    anchors.right: parent.right
                    anchors.rightMargin: 4
                    anchors.verticalCenter: parent.verticalCenter
                    visible: input.text !== ""
                    icon: "close"
                    label: "Clear the search"
                    fill: search.color
                    onClicked: input.text = ""
                }
            }
        }
    }

    Text {
        id: problem
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: top.bottom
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
        anchors.margins: 12
        anchors.topMargin: problem.visible ? 16 : 0
        clip: true
        spacing: 3
        visible: vault.state === "open" || vault.state === "locked"
        model: root.shown
        // room at the end, so the FAB never covers the last row
        footer: Item { width: 1; height: 88 }
        delegate: ItemRow {
            required property var modelData
            required property int index
            backend: vault
            width: ListView.view.width
            itemId: modelData.id
            open: root.openId === modelData.id
            codeUntil: root.codeUntil
            onToggled: root.openId = open ? "" : modelData.id
            onEditRequested: {
                sheet.itemId = modelData.id
                sheet.startTitle = modelData.title
                sheet.startUsername = modelData.username
                sheet.begin()
            }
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
        LiveShape {
            anchors.horizontalCenter: parent.horizontalCenter
            visible: root.listed || !list.visible
            size: 112
            live: vault.state === "paused"
            shape: vault.state === "down" ? MaterialShape.Shape.Boom
                 : vault.state === "paused" ? MaterialShape.Shape.Clover4Leaf : MaterialShape.Shape.Cookie12Sided
            color: vault.state === "down" ? Theme.color.error_container
                 : vault.state === "paused" ? Theme.color.tertiary_container : Theme.color.primary_container
            Icon {
                anchors.centerIn: parent
                size: 48
                name: vault.state === "down" ? "power_off" : vault.state === "paused" ? "hourglass_top"
                    : root.items.length === 0 ? "key" : "search"
                color: vault.state === "down" ? Theme.color.on_error_container
                     : vault.state === "paused" ? Theme.color.on_tertiary_container : Theme.color.on_primary_container
            }
        }
        Text {
            anchors.horizontalCenter: parent.horizontalCenter
            width: root.width - 64
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            color: Theme.color.on_surface_variant
            font.pixelSize: Theme.type.bodyLarge.size
            textFormat: Text.PlainText
            text: vault.state === "down" ? "tacitd isn't running. Start it with\nsystemctl --user start tacitd"
                : vault.state === "paused" ? "An admin command has the vault for a moment."
                : !root.listed ? ""
                : root.items.length === 0 ? "Nothing in the vault yet."
                : "Nothing matches \"" + root.query + "\"."
        }
    }

    // a short line after an action, over the list like a snackbar
    Rectangle {
        // over the sheet too, or a refused save says nothing
        z: 1
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: Math.max(96, sheet.covered + 16)
        visible: vault.notice !== ""
        width: noticeText.width + 32
        height: noticeText.implicitHeight + 24
        radius: Theme.corner.medium
        color: Theme.color.inverse_surface
        Text {
            id: noticeText
            anchors.centerIn: parent
            // a pixel over, or rounding wraps the last word
            width: Math.min(Math.ceil(implicitWidth) + 1, root.width - 64)
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
            text: vault.notice
            color: Theme.color.inverse_on_surface
            font.pixelSize: Theme.type.bodyMedium.size
        }
    }

    // the extended FAB for a new login
    Rectangle {
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: 16
        visible: vault.state === "open" || vault.state === "locked"
        width: fabRow.implicitWidth + 40
        height: 56
        Accessible.role: Accessible.Button
        Accessible.name: "New login"
        radius: fabArea.pressed ? Theme.corner.medium : Theme.corner.large
        color: Theme.layered(Theme.color.primary_container, Theme.color.on_primary_container, fabArea.pressed, fabArea.containsMouse)
        Behavior on radius {
            NumberAnimation {
                duration: Theme.motion.fastSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.fastSpatial
            }
        }
        Row {
            id: fabRow
            anchors.centerIn: parent
            spacing: 10
            Icon {
                anchors.verticalCenter: parent.verticalCenter
                name: "add"
                color: Theme.color.on_primary_container
            }
            Text {
                anchors.verticalCenter: parent.verticalCenter
                text: "New login"
                color: Theme.color.on_primary_container
                font.pixelSize: Theme.type.labelLargeEmphasized.size
                font.weight: Theme.type.labelLargeEmphasized.weight
            }
        }
        MouseArea {
            id: fabArea
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: {
                sheet.itemId = ""
                sheet.startTitle = root.query
                sheet.startUsername = ""
                sheet.begin()
            }
        }
    }

    EntrySheet {
        id: sheet
        anchors.fill: parent
        backend: vault
    }

    AboutSheet {
        id: about
        anchors.fill: parent
    }
}
