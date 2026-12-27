import QtQuick
import Tacit

// Appropriate Legal Notices for GPL 5(d), with the attribution the 7(b) term in NOTICE wants shown
Sheet {
    Column {
        width: parent.width
        spacing: 12
        Text {
            text: "Tacit"
            color: Theme.color.on_surface
            font.pixelSize: Theme.type.headlineMediumEmphasized.size
            font.weight: Theme.type.headlineMediumEmphasized.weight
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            color: Theme.color.on_surface
            font.pixelSize: Theme.type.bodyLarge.size
            text: "Based on Tacit by Clover (https://github.com/Cloveian)"
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            color: Theme.color.on_surface_variant
            font.pixelSize: Theme.type.bodyMedium.size
            text: "Copyright (C) 2026 Clover. Tacit is free software: you can redistribute it and/or modify it under the GNU General Public License, version 3 or (at your option) any later version, with an additional term under section 7(b), set out in NOTICE. It comes with ABSOLUTELY NO WARRANTY. The licence is in LICENSE next to the source, and at https://www.gnu.org/licenses/gpl-3.0.html.\n\nThis panel also holds code from others: components adapted from illogical-impulse by end-4 and the dots-hyprland contributors, under the GNU GPL version 3, so the panel as a whole is conveyed under version 3; end-4's rounded-polygon-qmljs shapes, under the Apache License 2.0, a port of AndroidX's graphics-shapes; and a subset of Google's Material Symbols Rounded font, under the Apache License 2.0.\n\nTacit is unaudited. Keep its recovery keys and password safe, and add its passkeys next to the ways you already sign in, never instead of them."
        }
    }
}
