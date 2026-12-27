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

    SegmentRect {
        anchors.fill: parent
        topRadius: root.open ? Theme.corner.extraLarge : root.topRadius
        bottomRadius: root.open ? Theme.corner.extraLarge : root.bottomRadius
        color: root.open ? Theme.color.surface_container_high
             : Theme.layered(Theme.color.surface_container, Theme.color.on_surface, area.pressed, area.containsMouse)
    }

    Item {
        id: head
        width: parent.width
        height: 72

        MaterialShape {
            id: avatar
            anchors.left: parent.left
            anchors.leftMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            implicitSize: 40
            // opening it turns the shape into a circle and back, the morph is end-4's
            shape: root.open ? MaterialShape.Shape.Circle : root.pick(root.title)
            color: root.passkey ? Theme.color.tertiary_container : Theme.color.primary_container
            Text {
                anchors.centerIn: parent
                text: root.title.length > 0 ? root.title[0].toUpperCase() : "?"
                color: root.passkey ? Theme.color.on_tertiary_container : Theme.color.on_primary_container
                font.pixelSize: Theme.type.titleMedium.size
                font.weight: Theme.type.titleMedium.weight
            }
        }

        Column {
            anchors.left: avatar.right
            anchors.leftMargin: 16
            anchors.right: spinner.left
            anchors.rightMargin: 8
            anchors.verticalCenter: parent.verticalCenter
            spacing: 2
            Text {
                width: parent.width
                elide: Text.ElideRight
                textFormat: Text.PlainText
                text: root.title
                color: Theme.color.on_surface
                font.pixelSize: Theme.type.bodyLarge.size
            }
            Text {
                width: parent.width
                elide: Text.ElideRight
                visible: text !== ""
                // a passkey's user name is whatever the site sent, and rich text would load its <img src>
                textFormat: Text.PlainText
                text: root.passkey ? (root.username !== "" ? "Passkey, " + root.username : "Passkey") : root.username
                color: Theme.color.on_surface_variant
                font.pixelSize: Theme.type.bodyMedium.size
            }
        }

        // waiting on tacitd, which is waiting on the user's click in its prompt
        MaterialLoadingIndicator {
            id: spinner
            anchors.right: parent.right
            anchors.rightMargin: 16
            anchors.verticalCenter: parent.verticalCenter
            implicitSize: root.waiting ? 32 : 0
            visible: root.waiting
            loading: root.waiting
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
            color: Theme.color.on_surface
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
                color: Theme.color.primary
                font.pixelSize: Theme.type.headlineSmall.size + 8
                font.letterSpacing: 2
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
                    color: Theme.color.secondary_container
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
                    }
                }
            }
        }

        Flow {
            width: parent.width
            spacing: 8
            PillButton {
                visible: root.username !== "" && !root.passkey
                text: "Copy user"
                enabled: root.free
                onClicked: root.backend.copy(root.itemId, "username")
            }
            PillButton {
                visible: !root.passkey
                text: "Copy password"
                enabled: root.free
                onClicked: root.backend.copy(root.itemId, "password")
            }
            PillButton {
                visible: !root.passkey
                text: root.showing ? "Hide" : "Show"
                enabled: root.showing || root.free
                onClicked: root.showing ? root.backend.hide() : root.backend.reveal(root.itemId)
            }
            PillButton {
                visible: !root.passkey
                text: "Code"
                enabled: root.free && !root.coded
                onClicked: root.backend.totp(root.itemId)
            }
            PillButton {
                visible: !root.passkey
                text: "Edit"
                enabled: root.free
                onClicked: root.editRequested()
            }
            PillButton {
                id: del
                property bool sure: false
                text: sure ? "Tap again to delete" : "Delete"
                fill: sure ? Theme.color.error_container : Theme.color.secondary_container
                ink: sure ? Theme.color.on_error_container : Theme.color.on_secondary_container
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
