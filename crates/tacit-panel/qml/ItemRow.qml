import QtQuick
import Tacit

// one entry in the list: a shape with its first letter, the title and the user name. a tap opens its actions under it
Item {
    id: root
    required property var backend
    property string itemId
    property string title
    property string username
    property bool passkey
    property bool open
    property real codeUntil
    property real topRadius
    property real bottomRadius
    signal toggled()
    signal editRequested()

    readonly property bool waiting: backend.busy === itemId
    // one action at a time over all the rows, the Rust side drops a second
    readonly property bool free: backend.busy === ""
    readonly property bool showing: backend.revealed_for === itemId && backend.revealed !== ""
    readonly property bool coded: backend.code_for === itemId && backend.code !== ""

    implicitHeight: head.height + (open ? body.implicitHeight : 0)
    clip: true
    Behavior on implicitHeight {
        NumberAnimation {
            duration: Theme.motion.defaultSpatialMs
            easing.type: Easing.BezierSpline
            easing.bezierCurve: Theme.motion.defaultSpatial
        }
    }

    // the same title always gets the same shape
    readonly property var shapes: [
        MaterialShape.Shape.Cookie9Sided, MaterialShape.Shape.Sunny, MaterialShape.Shape.Clover4Leaf,
        MaterialShape.Shape.SoftBurst, MaterialShape.Shape.Pentagon, MaterialShape.Shape.Arch,
        MaterialShape.Shape.Cookie6Sided, MaterialShape.Shape.Gem, MaterialShape.Shape.Puffy,
    ]
    function pick(s) {
        let h = 0
        for (let i = 0; i < s.length; i++)
            h = (h * 31 + s.charCodeAt(i)) % 9973
        return shapes[h % shapes.length]
    }

    // an open row takes its container colour, a passkey the tertiary one, like the web demo's lit cards
    // no on+Capital names, QML takes those for signal handlers
    readonly property color openFill: passkey ? Theme.color.tertiary_container : Theme.color.primary_container
    readonly property color openInk: passkey ? Theme.color.on_tertiary_container : Theme.color.on_primary_container
    readonly property color ink: open ? openInk : Theme.color.on_surface
    readonly property color softInk: open ? openInk : Theme.color.on_surface_variant

    SegmentRect {
        anchors.fill: parent
        topRadius: root.open ? Theme.corner.extraLarge : root.topRadius
        bottomRadius: root.open ? Theme.corner.extraLarge : root.bottomRadius
        color: root.open ? root.openFill
             : Theme.layered(Theme.color.surface_container, Theme.color.on_surface, area.pressed, area.containsMouse)
        Behavior on color { ColorAnimation { duration: Theme.motion.defaultEffectsMs } }
    }

    Item {
        id: head
        width: parent.width
        height: 72

        // waiting on tacitd, which is waiting on the user's click in its prompt, the shape turns and breathes
        LiveShape {
            id: avatar
            anchors.left: parent.left
            anchors.leftMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            size: 44
            live: root.waiting
            // opening it turns the shape into a circle and back, the morph is end-4's
            shape: root.open ? MaterialShape.Shape.Circle : root.pick(root.title)
            color: root.passkey ? Theme.color.tertiary : Theme.color.primary
            Text {
                anchors.centerIn: parent
                visible: !root.passkey
                text: root.title.length > 0 ? root.title[0].toUpperCase() : "?"
                color: Theme.color.on_primary
                font.pixelSize: Theme.type.titleMediumEmphasized.size + 2
                font.weight: Theme.type.titleMediumEmphasized.weight
            }
            Icon {
                anchors.centerIn: parent
                visible: root.passkey
                name: "passkey"
                color: Theme.color.on_tertiary
            }
        }

        Column {
            anchors.left: avatar.right
            anchors.leftMargin: 16
            anchors.right: parent.right
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            spacing: 2
            Text {
                width: parent.width
                elide: Text.ElideRight
                textFormat: Text.PlainText
                text: root.title
                color: root.ink
                font.pixelSize: Theme.type.titleMediumEmphasized.size
                font.weight: Theme.type.titleMediumEmphasized.weight
            }
            Text {
                width: parent.width
                elide: Text.ElideRight
                visible: text !== ""
                // a passkey's user name is whatever the site sent, and rich text would load its <img src>
                textFormat: Text.PlainText
                text: root.passkey ? (root.username !== "" ? "Passkey, " + root.username : "Passkey") : root.username
                color: root.softInk
                font.pixelSize: Theme.type.bodyMedium.size
            }
        }

        MouseArea {
            id: area
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: root.toggled()
        }
    }

    Column {
        id: body
        anchors.top: head.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        bottomPadding: 16
        spacing: 12
        visible: root.open || root.height > head.height

        // the password the user asked to see. never selectible, a copy goes through the Copy button
        Text {
            visible: root.showing
            width: parent.width
            wrapMode: Text.WrapAnywhere
            textFormat: Text.PlainText
            text: root.showing ? root.backend.revealed : ""
            color: root.openInk
            font.family: "monospace"
            font.pixelSize: Theme.type.titleMedium.size
        }

        Column {
            visible: root.coded
            width: parent.width
            spacing: 6
            Text {
                textFormat: Text.PlainText
                text: {
                    const c = root.coded ? root.backend.code : ""
                    return c.length === 6 ? c.slice(0, 3) + " " + c.slice(3) : c
                }
                color: root.openInk
                font.pixelSize: Theme.type.displaySmallEmphasized.size
                font.weight: Theme.type.displaySmallEmphasized.weight
                font.letterSpacing: 3
            }
            // the wavy progress indicator: the wave for the time left, a flat track for the rest
            Item {
                width: parent.width
                height: 12
                Rectangle {
                    anchors.verticalCenter: parent.verticalCenter
                    x: wave.width + 6
                    width: Math.max(0, parent.width - x)
                    height: 4
                    radius: 2
                    color: Qt.rgba(root.openInk.r, root.openInk.g, root.openInk.b, 0.24)
                }
                Item {
                    id: wave
                    height: parent.height
                    width: parent.width * Math.max(0, countdown.left) / 30
                    clip: true
                    WavyLine {
                        id: waveLine
                        width: wave.parent.width
                        height: parent.height
                        fullLength: wave.parent.width
                        frequency: 8
                        lineWidth: 4
                        color: root.openInk
                    }
                }
            }
        }

        // copy password filled in the vivd colour, the rest on the surface so they stand off the container
        Flow {
            width: parent.width
            spacing: 8
            PillButton {
                visible: !root.passkey
                icon: "key"
                text: "Copy password"
                fill: Theme.color.primary
                ink: Theme.color.on_primary
                enabled: root.free
                onClicked: root.backend.copy(root.itemId, "password")
            }
            PillButton {
                visible: root.username !== "" && !root.passkey
                icon: "person"
                text: "Copy user"
                fill: Theme.color.surface_container_high
                ink: Theme.color.on_surface
                enabled: root.free
                onClicked: root.backend.copy(root.itemId, "username")
            }
            PillButton {
                visible: !root.passkey
                icon: root.showing ? "visibility_off" : "visibility"
                text: root.showing ? "Hide" : "Show"
                fill: Theme.color.surface_container_high
                ink: Theme.color.on_surface
                enabled: root.showing || root.free
                onClicked: root.showing ? root.backend.hide() : root.backend.reveal(root.itemId)
            }
            PillButton {
                visible: !root.passkey
                icon: "pin"
                text: "Code"
                fill: Theme.color.surface_container_high
                ink: Theme.color.on_surface
                enabled: root.free && !root.coded
                onClicked: root.backend.totp(root.itemId)
            }
            PillButton {
                visible: !root.passkey
                icon: "edit"
                text: "Edit"
                fill: Theme.color.surface_container_high
                ink: Theme.color.on_surface
                enabled: root.free
                onClicked: root.editRequested()
            }
            PillButton {
                id: del
                property bool sure: false
                icon: "delete"
                text: sure ? "Tap again to delete" : "Delete"
                fill: sure ? Theme.color.error : Theme.color.surface_container_high
                ink: sure ? Theme.color.on_error : Theme.color.error
                enabled: root.free
                onClicked: {
                    if (sure) {
                        sure = false
                        root.backend.remove(root.itemId)
                    } else {
                        sure = true
                        unsure.restart()
                    }
                }
                Timer { id: unsure; interval: 3000; onTriggered: del.sure = false }
            }
        }
    }

    // the wave, while it shows
    Timer {
        id: countdown
        property real left: 0
        interval: 50
        repeat: true
        triggeredOnStart: true
        running: root.coded && root.open
        onTriggered: {
            left = Math.max(0, (root.codeUntil - Date.now()) / 1000)
            waveLine.requestPaint()
        }
    }

    onOpenChanged: if (!open && showing) backend.hide()
}
