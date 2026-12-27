import QtQuick
import Tacit

// M3 filled text field, the label moves up once it has text or focus
Item {
    id: root
    property string label
    property alias text: input.text
    property alias input: input

    implicitHeight: 56
    implicitWidth: 280

    Rectangle {
        anchors.fill: parent
        radius: Theme.corner.extraSmall
        color: Theme.layered(Theme.color.surface_container_highest, Theme.color.on_surface, false, area.containsMouse)
    }
    // squares off the bottom corners
    Rectangle {
        anchors.bottom: parent.bottom
        width: parent.width
        height: Theme.corner.extraSmall
        color: Theme.layered(Theme.color.surface_container_highest, Theme.color.on_surface, false, area.containsMouse)
    }
    Rectangle {
        anchors.bottom: parent.bottom
        width: parent.width
        height: input.activeFocus ? 2 : 1
        color: input.activeFocus ? Theme.color.primary : Theme.color.on_surface_variant
    }

    readonly property bool raised: input.activeFocus || input.text !== ""
    Text {
        x: 16
        y: root.raised ? 8 : (root.height - height) / 2
        text: root.label
        color: input.activeFocus ? Theme.color.primary : Theme.color.on_surface_variant
        font.pixelSize: root.raised ? Theme.type.labelMedium.size : Theme.type.bodyLarge.size
        Behavior on y {
            NumberAnimation {
                duration: Theme.motion.fastEffectsMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.fastEffects
            }
        }
    }
    TextInput {
        id: input
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.bottomMargin: 8
        color: Theme.color.on_surface
        selectionColor: Theme.color.primary_container
        selectedTextColor: Theme.color.on_primary_container
        font.pixelSize: Theme.type.bodyLarge.size
        clip: true
        activeFocusOnTab: true
    }
    MouseArea {
        id: area
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.IBeamCursor
        onPressed: mouse => { input.forceActiveFocus(); mouse.accepted = false }
    }
}
