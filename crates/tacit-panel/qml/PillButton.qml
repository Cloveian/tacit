import QtQuick
import Tacit

// filled tonal pill button, squares up a bit while pressed like Expressive buttons do
Item {
    id: root
    property string text
    signal clicked()

    implicitWidth: label.implicitWidth + 48
    implicitHeight: 40
    opacity: enabled ? 1 : 0.38

    Rectangle {
        anchors.fill: parent
        radius: area.pressed ? Theme.corner.small : height / 2
        color: Theme.layered(Theme.color.secondaryContainer, Theme.color.onSecondaryContainer, area.pressed, area.containsMouse)
        Behavior on radius {
            NumberAnimation {
                duration: Theme.motion.fastSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.fastSpatial
            }
        }
    }
    Text {
        id: label
        anchors.centerIn: parent
        text: root.text
        color: Theme.color.onSecondaryContainer
        font.pixelSize: Theme.type.labelLarge.size
        font.weight: Theme.type.labelLarge.weight
    }
    MouseArea {
        id: area
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.clicked()
    }
}
