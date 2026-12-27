import QtQuick
import Tacit

// adding a login, or editing one, over the list. a password is never typed here: a new one is made on the Rust side and goes straight to tacitd
Sheet {
    id: root
    required property var backend
    // empty to add, an item's id to edit it
    property string itemId: ""
    property string startTitle: ""
    property string startUsername: ""
    // waiting on this form's save, a late one from an older form leaves it open
    property bool saving: false

    readonly property bool editing: itemId !== ""
    property int length: 20
    property bool newPassword: !editing

    function begin() {
        title.text = startTitle
        username.text = startUsername
        url.text = ""
        typedPassword.text = ""
        typedTotp.text = ""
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
        backend.type_secrets(typedPassword.text, typedTotp.text)
        if (editing)
            backend.edit(itemId, title.text, username.text, url.text, newPassword ? length : 0)
        else
            backend.add(title.text, username.text, url.text, length)
    }

    // kept while the sheet is up, a retry after a refused prompt sends them again. Qt's own copies stay either way
    onShownChanged: if (!shown) {
        typedPassword.text = ""
        typedTotp.text = ""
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

    Column {
        width: parent.width
        spacing: 16

        Text {
            text: root.editing ? "Edit login" : "New login"
            color: Theme.color.on_surface
            font.pixelSize: Theme.type.headlineMediumEmphasized.size
            font.weight: Theme.type.headlineMediumEmphasized.weight
        }
        Field { id: title; width: parent.width; label: "Title" }
        Field { id: username; width: parent.width; label: "User name" }
        Field { id: url; width: parent.width; label: "Website" }

        // the testing shortcut, TACIT_PANEL_TYPED=1 (todo, goes once there's a real input)
        Field {
            id: typedPassword
            visible: root.backend.typed
            width: parent.width
            label: "Password"
            input.echoMode: TextInput.Password
            input.inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        }
        Field {
            id: typedTotp
            visible: root.backend.typed
            width: parent.width
            label: "TOTP secret"
            input.echoMode: TextInput.Password
            input.inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
        }
        Text {
            visible: root.backend.typed
            width: parent.width
            wrapMode: Text.Wrap
            text: "Testing only, typed text stays in memory."
            color: Theme.color.error
            font.pixelSize: Theme.type.bodyMedium.size
        }

        Row {
            width: parent.width
            spacing: 8
            PillButton {
                visible: root.editing
                icon: "key"
                text: root.newPassword ? "New password" : "Keep the password"
                fill: root.newPassword ? Theme.color.primary_container : Theme.color.secondary_container
                ink: root.newPassword ? Theme.color.on_primary_container : Theme.color.on_secondary_container
                onClicked: root.newPassword = !root.newPassword
            }
            IconButton {
                visible: root.newPassword
                implicitWidth: 40
                implicitHeight: 40
                icon: "remove"
                label: "Shorter"
                fill: Theme.color.secondary_container
                ink: Theme.color.on_secondary_container
                enabled: root.length > 8
                onClicked: root.length -= 4
            }
            Text {
                visible: root.newPassword
                anchors.verticalCenter: parent.verticalCenter
                text: root.length + " characters"
                color: Theme.color.on_surface_variant
                font.pixelSize: Theme.type.labelLarge.size
            }
            IconButton {
                visible: root.newPassword
                implicitWidth: 40
                implicitHeight: 40
                icon: "add"
                label: "Longer"
                fill: Theme.color.secondary_container
                ink: Theme.color.on_secondary_container
                enabled: root.length < 64
                onClicked: root.length += 4
            }
        }

        Text {
            width: parent.width
            wrapMode: Text.Wrap
            visible: root.newPassword
            text: "Made here and sent straight to the vault. Copy it from the list afterwards."
            color: Theme.color.on_surface_variant
            font.pixelSize: Theme.type.bodyMedium.size
        }

        Row {
            anchors.right: parent.right
            spacing: 8
            PillButton { icon: "close"; text: "Cancel"; onClicked: root.close() }
            PillButton {
                id: saveButton
                icon: "check"
                text: "Save"
                fill: Theme.color.primary
                ink: Theme.color.on_primary
                enabled: title.text.trim() !== "" && root.backend.busy === ""
                onClicked: root.save()
            }
        }
    }
}
