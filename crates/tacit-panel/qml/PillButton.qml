import QtQuick
import Tacit

// filled tonal pill button, an icon before its label if it has one, squares up a bit while pressed like Expressive buttons do
Item {
    id: root
    property string text
    property string icon
    // tonal by default, the error colours for a delete
    property color fill: Theme.color.secondary_container
    property color ink: Theme.color.on_secondary_container
    signal clicked()

    implicitWidth: content.implicitWidth + (icon !== "" ? 40 : 48)
    implicitHeight: 40
    Accessible.role: Accessible.Button
    Accessible.name: text
    Behavior on implicitWidth {
        NumberAnimation {
            duration: Theme.motion.fastSpatialMs
            easing.type: Easing.BezierSpline
            easing.bezierCurve: Theme.motion.fastSpatial
        }
    }
    opacity: enabled ? 1 : 0.38

    Rectangle {
        anchors.fill: parent
        radius: area.pressed ? Theme.corner.small : height / 2
        color: Theme.layered(root.fill, root.ink, area.pressed, area.containsMouse)
        Behavior on radius {
            NumberAnimation {
                duration: Theme.motion.fastSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.fastSpatial
            }
        }
    }
    Row {
        id: content
        anchors.centerIn: parent
        spacing: 8
        Icon {
            visible: root.icon !== ""
            anchors.verticalCenter: parent.verticalCenter
            name: root.icon
            size: 18
            color: root.ink
        }
        Text {
            anchors.verticalCenter: parent.verticalCenter
            text: root.text
            color: root.ink
            font.pixelSize: Theme.type.labelLarge.size
            font.weight: Theme.type.labelLarge.weight
        }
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
