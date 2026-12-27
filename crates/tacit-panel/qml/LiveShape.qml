import QtQuick
import Tacit

// an Expressive shape around an icon or a letter, turns and breathes while live like the web demo's running step
Item {
    id: root
    property var shape: MaterialShape.Shape.Cookie9Sided
    property color color
    property bool live: false
    property real size: 40
    default property alias content: inside.data

    implicitWidth: size
    implicitHeight: size

    Item {
        id: spin
        anchors.fill: parent

        MaterialShape {
            anchors.fill: parent
            implicitSize: root.size
            shape: root.shape
            color: root.color
        }
        // turned back so whats inside stays upright
        Item {
            id: inside
            anchors.fill: parent
            rotation: -spin.rotation
        }

        // both finish the turn or breath they're in, so it stops upright and at its size
        RotationAnimation on rotation {
            running: root.live
            alwaysRunToEnd: true
            loops: Animation.Infinite
            from: 0
            to: 360
            duration: 4000
        }
        SequentialAnimation on scale {
            running: root.live
            alwaysRunToEnd: true
            loops: Animation.Infinite
            NumberAnimation { to: 1.15; duration: 700; easing.type: Easing.InOutSine }
            NumberAnimation { to: 1; duration: 700; easing.type: Easing.InOutSine }
        }
    }
}
