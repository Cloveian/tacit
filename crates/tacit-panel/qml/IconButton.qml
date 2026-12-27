import QtQuick
import Tacit

// round tonal icon button, squarer while pressed
Item {
    id: root
    property string icon
    // what a screen reader says, the icon alone says nothing
    property string label
    property color fill: Theme.color.surface_container_highest
    property color ink: Theme.color.on_surface_variant
    signal clicked()

    implicitWidth: 48
    implicitHeight: 48
    opacity: enabled ? 1 : 0.38
    Accessible.role: Accessible.Button
    Accessible.name: label

    Rectangle {
        anchors.fill: parent
        radius: area.pressed ? Theme.corner.medium : width / 2
        color: Theme.layered(root.fill, root.ink, area.pressed, area.containsMouse)
        Behavior on radius {
            NumberAnimation {
                duration: Theme.motion.fastSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.fastSpatial
            }
        }
    }
    Icon {
        anchors.centerIn: parent
        name: root.icon
        color: root.ink
    }
    MouseArea {
        id: area
        anchors.fill: parent
        hoverEnabled: true
        enabled: root.enabled
        cursorShape: Qt.PointingHandCursor
        onClicked: root.clicked()
    }
}
