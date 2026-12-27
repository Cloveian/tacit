// Adapted from illogical-impulse in end-4/dots-hyprland (https://github.com/end-4/dots-hyprland, commit c4f0582c),
// copyright end-4 and the dots-hyprland contributors, under the GNU GPL version 3 (it states no "or later").
// Changed for Tacit on 2026-12-25: Appearance's colours and curves swapped for Theme's (the standard curve written out), Quickshell's module imports dropped.
// Changed for Tacit on 2026-12-27: Theme's colour names went snake_case.
pragma ComponentBehavior: Bound
import QtQuick
import Tacit

Rectangle {
    id: root

    property bool loading: true
    property double pullProgress: 0

    // Size, color
    property double implicitSize: 48
    implicitWidth: implicitSize
    implicitHeight: implicitSize
    radius: Math.min(width, height) / 2
    color: Theme.color.primary_container
    property double baseShapeSize: root.implicitSize * 0.7
    property double leapZoomSize: root.baseShapeSize * 1.2
    property double leapZoomProgress: 0

    // Shape
    property list<var> shapes: [
        MaterialShape.Shape.SoftBurst,
        MaterialShape.Shape.Cookie9Sided,
        MaterialShape.Shape.Pentagon,
        MaterialShape.Shape.Pill,
        MaterialShape.Shape.Sunny,
        MaterialShape.Shape.Cookie4Sided,
        MaterialShape.Shape.Oval,
    ]
    property int shapeIndex: 0
    property double pullRotation: root.loading ? 0 : -(root.pullProgress * 360)
    property double continuousRotation: 0
    property double leapRotation: 0
    rotation: pullRotation + continuousRotation + leapRotation

    RotationAnimation on continuousRotation {
        running: root.loading
        duration: 12000
        easing.type: Easing.Linear
        loops: Animation.Infinite
        from: 0
        to: 360
    }
    Timer {
        interval: 800
        running: root.loading
        repeat: true
        onTriggered: leapAnimation.start()
    }
    ParallelAnimation {
        id: leapAnimation
        PropertyAction { target: root; property: "shapeIndex"; value: (root.shapeIndex + 1) % root.shapes.length }
        RotationAnimation {
            target: root
            direction: RotationAnimation.Shortest
            property: "leapRotation"
            to: (root.leapRotation + 90) % 360
            duration: 350
            easing.type: Easing.InOutQuad
        }
        NumberAnimation {
            target: root
            property: "leapZoomProgress"
            from: 0
            to: 1
            duration: 750
            easing.type: Easing.BezierSpline
            easing.bezierCurve: [0.2, 0, 0, 1, 1, 1]
        }
    }

    MaterialShape {
        id: shape
        anchors.centerIn: parent
        shape: root.shapes[root.shapeIndex]
        implicitSize: {
            const leapZoomDiff = root.leapZoomSize - root.baseShapeSize
            const progressFirstHalf = Math.min(root.leapZoomProgress, 0.5) * 2;
            const progressSecondHalf = Math.max(root.leapZoomProgress - 0.5, 0) * 2;
            return root.baseShapeSize + leapZoomDiff * progressFirstHalf - leapZoomDiff * progressSecondHalf;
        }
        color: Theme.color.on_primary_container

        animation: NumberAnimation {
            duration: Theme.motion.fastSpatialMs
            easing.type: Easing.BezierSpline
            easing.bezierCurve: Theme.motion.fastSpatial
        }
    }
}
