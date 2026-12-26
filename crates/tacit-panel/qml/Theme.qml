pragma Singleton
import QtQuick

// Material 3 Expressive tokens, the same ones the Android and Wear OS apps take from Material Theme Builder
// the colours are Theme Builder's baseline until Tacit has a seed colour of its own (todo)
QtObject {
    readonly property bool dark: Qt.styleHints.colorScheme === Qt.ColorScheme.Dark

    readonly property QtObject color: QtObject {
        readonly property color primary: dark ? "#d0bcff" : "#6750a4"
        readonly property color onPrimary: dark ? "#381e72" : "#ffffff"
        readonly property color primaryContainer: dark ? "#4f378b" : "#eaddff"
        readonly property color onPrimaryContainer: dark ? "#eaddff" : "#4f378b"
        readonly property color secondary: dark ? "#ccc2dc" : "#625b71"
        readonly property color onSecondary: dark ? "#332d41" : "#ffffff"
        readonly property color secondaryContainer: dark ? "#4a4458" : "#e8def8"
        readonly property color onSecondaryContainer: dark ? "#e8def8" : "#4a4458"
        readonly property color tertiary: dark ? "#efb8c8" : "#7d5260"
        readonly property color tertiaryContainer: dark ? "#633b48" : "#ffd8e4"
        readonly property color onTertiaryContainer: dark ? "#ffd8e4" : "#633b48"
        readonly property color error: dark ? "#f2b8b5" : "#b3261e"
        readonly property color onError: dark ? "#601410" : "#ffffff"
        readonly property color errorContainer: dark ? "#8c1d18" : "#f9dedc"
        readonly property color onErrorContainer: dark ? "#f9dedc" : "#8c1d18"
        readonly property color surface: dark ? "#141218" : "#fef7ff"
        readonly property color onSurface: dark ? "#e6e0e9" : "#1d1b20"
        readonly property color onSurfaceVariant: dark ? "#cac4d0" : "#49454f"
        readonly property color surfaceContainerLowest: dark ? "#0f0d13" : "#ffffff"
        readonly property color surfaceContainerLow: dark ? "#1d1b20" : "#f7f2fa"
        readonly property color surfaceContainer: dark ? "#211f26" : "#f3edf7"
        readonly property color surfaceContainerHigh: dark ? "#2b2930" : "#ece6f0"
        readonly property color surfaceContainerHighest: dark ? "#36343b" : "#e6e0e9"
        readonly property color outline: dark ? "#938f99" : "#79747e"
        readonly property color outlineVariant: dark ? "#49454f" : "#cac4d0"
        readonly property color inverseSurface: dark ? "#e6e0e9" : "#322f35"
        readonly property color inverseOnSurface: dark ? "#322f35" : "#f5eff7"
        readonly property color scrim: "#000000"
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
