import QtQuick
import Tacit

// adding a login, or editing one, over the list. a password is never typed here: a new one is made on the Rust side and goes straight to tacitd
Item {
    id: root
    required property var backend
    // empty to add, an item's id to edit it
    property string itemId: ""
    property string startTitle: ""
    property string startUsername: ""
    property bool shown: false
    // waiting on this form's save, a late one from an older form leaves it open
    property bool saving: false
    // how far up the window it reaches right now, for the notice
    readonly property real covered: height - sheet.y

    readonly property bool editing: itemId !== ""
    property int length: 20
    property bool newPassword: !editing

    visible: shown || sheet.y < height
    function begin() {
        title.text = startTitle
        username.text = startUsername
        url.text = ""
        length = 20
        newPassword = !editing
        saving = false
        backend.notice = ""
        shown = true
        // the URL isn't in the list, only behind a get
        if (editing)
            backend.details(itemId)
        title.input.forceActiveFocus()
    }
    function close() { shown = false }
    function save() {
        // focus stays in a field while it slides away, an Enter then would add it twice
        if (!shown || !saveButton.enabled)
            return
        saving = true
        if (editing)
            backend.edit(itemId, title.text, username.text, url.text, newPassword ? length : 0)
        else
            backend.add(title.text, username.text, url.text, length)
    }

    Keys.onEscapePressed: close()
    Keys.onReturnPressed: save()
    Keys.onEnterPressed: save()

    Connections {
        target: root.backend
        // what the list had can be behind tacitd, so a field nobody typed in takes tacitd's
        function onDetailed(id, t, user, link) {
            if (id !== root.itemId)
                return
            if (title.text === root.startTitle)
                title.text = t
            if (username.text === root.startUsername)
                username.text = user
            if (url.text === "")
                url.text = link
        }
        function onSaved() { if (root.saving) root.close() }
    }

    Rectangle {
        anchors.fill: parent
        color: Theme.color.scrim
        opacity: root.shown ? 0.32 : 0
        Behavior on opacity { NumberAnimation { duration: Theme.motion.defaultEffectsMs } }
        MouseArea { anchors.fill: parent; onClicked: root.close() }
    }

    SegmentRect {
        id: sheet
        width: parent.width
        height: form.implicitHeight + 48
        y: root.shown ? parent.height - height : parent.height
        topRadius: Theme.corner.extraLarge
        bottomRadius: 0
        color: Theme.color.surfaceContainerLow
        Behavior on y {
            NumberAnimation {
                duration: Theme.motion.defaultSpatialMs
                easing.type: Easing.BezierSpline
                easing.bezierCurve: Theme.motion.defaultSpatial
            }
        }
        MouseArea { anchors.fill: parent }

        Column {
            id: form
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: 24
            spacing: 16

            Text {
                text: root.editing ? "Edit login" : "New login"
                color: Theme.color.onSurface
                font.pixelSize: Theme.type.headlineSmall.size
            }
            Field { id: title; width: parent.width; label: "Title" }
            Field { id: username; width: parent.width; label: "User name" }
            Field { id: url; width: parent.width; label: "Website" }

            Row {
                width: parent.width
                spacing: 8
                PillButton {
                    visible: root.editing
                    text: root.newPassword ? "New password" : "Keep the password"
                    fill: root.newPassword ? Theme.color.primaryContainer : Theme.color.secondaryContainer
                    ink: root.newPassword ? Theme.color.onPrimaryContainer : Theme.color.onSecondaryContainer
                    onClicked: root.newPassword = !root.newPassword
                }
                PillButton { visible: root.newPassword; text: "-"; enabled: root.length > 8; onClicked: root.length -= 4 }
                Text {
                    visible: root.newPassword
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.length + " characters"
                    color: Theme.color.onSurfaceVariant
                    font.pixelSize: Theme.type.labelLarge.size
                }
                PillButton { visible: root.newPassword; text: "+"; enabled: root.length < 64; onClicked: root.length += 4 }
            }

            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: root.newPassword
                text: "Made here and sent straight to the vault. Copy it from the list afterwards."
                color: Theme.color.onSurfaceVariant
                font.pixelSize: Theme.type.bodyMedium.size
            }

            Row {
                anchors.right: parent.right
                spacing: 8
                PillButton { text: "Cancel"; onClicked: root.close() }
                PillButton {
                    id: saveButton
                    text: "Save"
                    fill: Theme.color.primary
                    ink: Theme.color.onPrimary
                    enabled: title.text.trim() !== "" && root.backend.busy === ""
                    onClicked: root.save()
                }
            }
        }
    }
}
