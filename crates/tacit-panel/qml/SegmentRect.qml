import QtQuick

// rectangle with one radius on top and another at the bottom, for list segments
// Rectangle's own topLeftRadius needs Qt 6.7
Item {
    id: root
    property color color
    property real topRadius: 4
    property real bottomRadius: 4

    Rectangle {
        anchors.fill: parent
        color: root.color
        radius: Math.max(root.topRadius, root.bottomRadius)
    }
    // the half with the smaller corners, over the big ones
    Rectangle {
        visible: root.topRadius !== root.bottomRadius
        width: parent.width
        height: parent.height / 2
        y: root.topRadius < root.bottomRadius ? 0 : parent.height / 2
        color: root.color
        radius: Math.min(root.topRadius, root.bottomRadius)
    }
}
