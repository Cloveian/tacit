import QtQuick
import Tacit

// one entry in the list: a shape with its first letter, the title and the user name
Item {
    id: root
    property string title
    property string username
    property bool passkey
    property real topRadius
    property real bottomRadius
    signal clicked()

    implicitHeight: 72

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
        topRadius: root.topRadius
        bottomRadius: root.bottomRadius
        color: Theme.layered(Theme.color.surfaceContainer, Theme.color.onSurface, area.pressed, area.containsMouse)
    }

    MaterialShape {
        id: avatar
        anchors.left: parent.left
        anchors.leftMargin: 16
        anchors.verticalCenter: parent.verticalCenter
        implicitSize: 40
        shape: root.pick(root.title)
        color: root.passkey ? Theme.color.tertiaryContainer : Theme.color.primaryContainer
        Text {
            anchors.centerIn: parent
            text: root.title.length > 0 ? root.title[0].toUpperCase() : "?"
            color: root.passkey ? Theme.color.onTertiaryContainer : Theme.color.onPrimaryContainer
            font.pixelSize: Theme.type.titleMedium.size
            font.weight: Theme.type.titleMedium.weight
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
            color: Theme.color.onSurface
            font.pixelSize: Theme.type.bodyLarge.size
        }
        Text {
            width: parent.width
            elide: Text.ElideRight
            visible: text !== ""
            // a passkey's user name is whatever the site sent, and rich text would load its <img src>
            textFormat: Text.PlainText
            text: root.passkey ? (root.username !== "" ? "Passkey, " + root.username : "Passkey") : root.username
            color: Theme.color.onSurfaceVariant
            font.pixelSize: Theme.type.bodyMedium.size
        }
    }

    MouseArea {
        id: area
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.clicked()
    }
}
