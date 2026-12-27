import QtQuick
import Tacit

// a Material Symbols Rounded icon by its name, from the subset in fonts/ (a name not in it shows as the word)
Text {
    property string name
    property int size: 24

    width: size
    height: size
    text: name
    textFormat: Text.PlainText
    horizontalAlignment: Text.AlignHCenter
    verticalAlignment: Text.AlignVCenter
    font.family: Theme.symbols.name
    font.pixelSize: size
}
