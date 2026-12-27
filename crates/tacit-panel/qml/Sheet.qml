import QtQuick
import Tacit

// bottom sheet over the window with a scrim, scrolls once whats in it is taller than the window
Item {
    id: root
    property bool shown: false
    // laid out inside 24 px margins
    default property alias content: body.data
    // how far up the window it reaches right now, for the notice
    readonly property real covered: height - sheet.y

    visible: shown || sheet.y < height

    Rectangle {
        anchors.fill: parent
        color: Theme.color.scrim
        opacity: root.shown ? 0.32 : 0
        Behavior on opacity { NumberAnimation { duration: Theme.motion.defaultEffectsMs } }
        MouseArea { anchors.fill: parent; onClicked: root.shown = false }
    }

    SegmentRect {
        id: sheet
        width: parent.width
        // 48 px of scrim left to tap away
        height: Math.min(parent.height - 48, flick.contentHeight)
        y: root.shown ? parent.height - height : parent.height
        topRadius: Theme.corner.extraLarge
        bottomRadius: 0
        color: Theme.color.surface_container_low
        Behavior on y {
            NumberAnimation {
                duration: Theme.motion.defaultSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.defaultSpatial
            }
        }
        MouseArea { anchors.fill: parent }

        Flickable {
            id: flick
            anchors.fill: parent
            clip: true
            contentHeight: body.childrenRect.height + 48
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds
            Item {
                id: body
                x: 24
                y: 24
                width: flick.width - 48
            }
        }
    }
}
