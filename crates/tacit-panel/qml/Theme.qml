pragma Singleton
import QtQuick
import Tacit

// Material 3 Expressive tokens, the same roles, shapes and type as the Android and Wear OS apps
// colours from colors.rs
QtObject {
    id: theme
    // the desktop's word first, Qt's guess only when it gives none
    readonly property bool dark: Colors.mode !== "" ? Colors.mode === "dark" : Qt.styleHints.colorScheme === Qt.ColorScheme.Dark
    readonly property var scheme: JSON.parse(Colors.scheme)[dark ? "dark" : "light"]

    // Material Symbols Rounded, the subset in fonts/. Icon.qml uses it
    readonly property FontLoader symbols: FontLoader { source: "qrc:/tacit/material-symbols-rounded.woff2" }

    // M3's own role names, snake_case: QML takes onSurface for a signal handler, and the property silently reads undefined
    readonly property QtObject color: QtObject {
        readonly property color primary: theme.scheme.primary
        readonly property color on_primary: theme.scheme.on_primary
        readonly property color primary_container: theme.scheme.primary_container
        readonly property color on_primary_container: theme.scheme.on_primary_container
        readonly property color inverse_primary: theme.scheme.inverse_primary
        readonly property color secondary: theme.scheme.secondary
        readonly property color on_secondary: theme.scheme.on_secondary
        readonly property color secondary_container: theme.scheme.secondary_container
        readonly property color on_secondary_container: theme.scheme.on_secondary_container
        readonly property color tertiary: theme.scheme.tertiary
        readonly property color on_tertiary: theme.scheme.on_tertiary
        readonly property color tertiary_container: theme.scheme.tertiary_container
        readonly property color on_tertiary_container: theme.scheme.on_tertiary_container
        readonly property color error: theme.scheme.error
        readonly property color on_error: theme.scheme.on_error
        readonly property color error_container: theme.scheme.error_container
        readonly property color on_error_container: theme.scheme.on_error_container
        readonly property color surface: theme.scheme.surface
        readonly property color on_surface: theme.scheme.on_surface
        readonly property color on_surface_variant: theme.scheme.on_surface_variant
        readonly property color surface_container_lowest: theme.scheme.surface_container_lowest
        readonly property color surface_container_low: theme.scheme.surface_container_low
        readonly property color surface_container: theme.scheme.surface_container
        readonly property color surface_container_high: theme.scheme.surface_container_high
        readonly property color surface_container_highest: theme.scheme.surface_container_highest
        readonly property color outline: theme.scheme.outline
        readonly property color outline_variant: theme.scheme.outline_variant
        readonly property color inverse_surface: theme.scheme.inverse_surface
        readonly property color inverse_on_surface: theme.scheme.inverse_on_surface
        readonly property color scrim: theme.scheme.scrim
    }

    // the shape scale, corner radii in px
    readonly property QtObject corner: QtObject {
        readonly property int extraSmall: 4
        readonly property int small: 8
        readonly property int medium: 12
        readonly property int large: 16
        readonly property int largeIncreased: 20
        readonly property int extraLarge: 28
        readonly property int extraLargeIncreased: 32
        readonly property int extraExtraLarge: 48
        readonly property int full: 9999
    }

    // the type scale: px and weight
    readonly property QtObject type: QtObject {
        readonly property QtObject headlineSmall: QtObject { readonly property int size: 24; readonly property int weight: Font.Normal }
        readonly property QtObject titleLarge: QtObject { readonly property int size: 22; readonly property int weight: Font.Normal }
        readonly property QtObject titleMedium: QtObject { readonly property int size: 16; readonly property int weight: Font.Medium }
        readonly property QtObject bodyLarge: QtObject { readonly property int size: 16; readonly property int weight: Font.Normal }
        readonly property QtObject bodyMedium: QtObject { readonly property int size: 14; readonly property int weight: Font.Normal }
        readonly property QtObject labelLarge: QtObject { readonly property int size: 14; readonly property int weight: Font.Medium }
        readonly property QtObject labelMedium: QtObject { readonly property int size: 12; readonly property int weight: Font.Medium }
        readonly property QtObject displayMedium: QtObject { readonly property int size: 45; readonly property int weight: Font.Normal }
        // Expressive's emphasized styles, the same sizes a step heavier, for what the eye should land on first
        readonly property QtObject headlineMediumEmphasized: QtObject { readonly property int size: 28; readonly property int weight: Font.Bold }
        readonly property QtObject titleMediumEmphasized: QtObject { readonly property int size: 16; readonly property int weight: Font.Bold }
        readonly property QtObject labelLargeEmphasized: QtObject { readonly property int size: 14; readonly property int weight: Font.Bold }
        readonly property QtObject displaySmallEmphasized: QtObject { readonly property int size: 36; readonly property int weight: Font.DemiBold }
    }

    // Material's cubic-bezier stand-ins for its springs. spatial ones overshoot, effects (colour, opacity) don't
    readonly property QtObject motion: QtObject {
        readonly property var fastSpatial: [0.42, 1.67, 0.21, 0.90, 1, 1]
        readonly property int fastSpatialMs: 350
        readonly property var defaultSpatial: [0.38, 1.21, 0.22, 1.00, 1, 1]
        readonly property int defaultSpatialMs: 500
        readonly property var slowSpatial: [0.39, 1.29, 0.35, 0.98, 1, 1]
        readonly property int slowSpatialMs: 650
        readonly property var fastEffects: [0.31, 0.94, 0.34, 1.00, 1, 1]
        readonly property int fastEffectsMs: 150
        readonly property var defaultEffects: [0.34, 0.80, 0.34, 1.00, 1, 1]
        readonly property int defaultEffectsMs: 200
    }

    // state layers, from the spec
    readonly property real hoverOpacity: 0.08
    readonly property real pressOpacity: 0.10

    // base with the state layer in its content colour (on) over it
    function layered(base, on, pressed, hovered) {
        const a = pressed ? pressOpacity : hovered ? hoverOpacity : 0
        return Qt.tint(base, Qt.rgba(on.r, on.g, on.b, a))
    }
}
