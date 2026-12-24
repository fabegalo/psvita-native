import QtQuick
import NativeLauncher
import NativeLauncher.Backend

// Portrait artwork when the user has some, otherwise a generated game case: dark plastic, a band
// coloured by kind and a title panel derived from the title. The game's own square icon0.png sits
// inside the panel. It does not reproduce retail packaging.
Item {
    id: art
    property string cover: ""
    property string title: ""
    property string region: ""
    property string caption: ""   // PS Vita, PKG or Homebrew
    property bool dimmed: false
    property bool compact: false  // thumbnails: shapes only
    property real radius: Theme.radius
    readonly property real aspect: Theme.coverAspect
    readonly property bool hasImage: cover.length > 0 && image.status === Image.Ready && !squareIcon
    readonly property bool squareIcon: icon.status === Image.Ready && icon.implicitWidth >= icon.implicitHeight

    readonly property var panelPalettes: [
        ["#1a8cff", "#06203f"], ["#e3262e", "#3a0609"], ["#f59e0b", "#4a1d03"], ["#18b47b", "#052e20"],
        ["#a855f7", "#2a0b47"], ["#06b6d4", "#032c38"], ["#f43f5e", "#3f0a1c"], ["#84cc16", "#1d2e05"]
    ]
    function hash(text) {
        let h = 7
        for (let i = 0; i < text.length; ++i) h = (h * 31 + text.charCodeAt(i)) | 0
        return Math.abs(h)
    }
    readonly property var colors: panelPalettes[hash(title) % panelPalettes.length]
    readonly property color band: caption === "Homebrew" ? "#9aa0ad" : Theme.accent

    // Case
    Rectangle {
        id: shell
        anchors.fill: parent
        visible: !art.hasImage
        radius: art.radius
        gradient: Gradient {
            GradientStop { position: 0.0; color: "#1d1d24" }
            GradientStop { position: 1.0; color: "#08080b" }
        }
        border.color: Theme.alpha("#ffffff", 0.12)

        // System band
        Rectangle {
            id: bandRect
            x: 1
            y: 1
            width: parent.width - 2
            height: parent.height * 0.1
            radius: art.radius - 1
            color: art.band
            Rectangle { // square off the lower corners
                anchors.bottom: parent.bottom
                width: parent.width
                height: parent.radius
                color: parent.color
            }
            Text {
                anchors.left: parent.left
                anchors.leftMargin: shell.width * 0.07
                anchors.verticalCenter: parent.verticalCenter
                visible: !art.compact
                text: art.caption.toUpperCase()
                color: "#ffffff"
                font.pixelSize: Math.max(7, shell.width * 0.065)
                font.weight: Font.Black
                font.letterSpacing: 1.2
                font.italic: true
            }
            Text {
                anchors.right: parent.right
                anchors.rightMargin: shell.width * 0.07
                anchors.verticalCenter: parent.verticalCenter
                visible: !art.compact
                text: art.region
                color: Theme.alpha("#ffffff", 0.8)
                font.pixelSize: Math.max(7, shell.width * 0.058)
                font.weight: Font.Bold
            }
        }
        // Title panel
        Rectangle {
            id: panel
            x: parent.width * 0.07
            y: bandRect.y + bandRect.height + parent.height * 0.04
            width: parent.width * 0.86
            height: parent.height * 0.74
            radius: Math.max(3, art.radius * 0.5)
            clip: true
            gradient: Gradient {
                GradientStop { position: 0.0; color: art.colors[0] }
                GradientStop { position: 1.0; color: art.colors[1] }
            }
            border.color: Theme.alpha("#000000", 0.35)

            // Speed stripes
            Repeater {
                model: 5
                Rectangle {
                    required property int index
                    width: panel.width * 1.6
                    height: Math.max(2, panel.height * (0.05 - index * 0.007))
                    x: -panel.width * 0.2
                    y: panel.height * (0.2 + index * 0.085)
                    rotation: -18
                    color: Theme.alpha("#ffffff", 0.16 - index * 0.025)
                }
            }
            Image {
                id: icon
                width: Math.min(panel.width * (art.compact ? 0.96 : 0.6), panel.height * 0.96)
                height: width
                x: (panel.width - width) / 2
                y: art.compact ? (panel.height - height) / 2 : panel.height * 0.09
                visible: art.squareIcon
                source: art.cover
                asynchronous: true
                fillMode: Image.PreserveAspectFit
                smooth: true
            }
            Text {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                anchors.margins: panel.width * 0.08
                visible: !art.compact
                text: art.title
                color: "#ffffff"
                style: Text.Raised
                styleColor: Theme.alpha("#000000", 0.4)
                font.pixelSize: Math.max(10, panel.width * 0.11)
                font.weight: Font.Black
                font.italic: true
                wrapMode: Text.WordWrap
                maximumLineCount: art.squareIcon ? 2 : 4
                elide: Text.ElideRight
                lineHeight: 0.95
            }
        }
        // Spine ridge
        Rectangle {
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.bottom: parent.bottom
            anchors.bottomMargin: parent.height * 0.035
            width: parent.width * 0.3
            height: Math.max(2, parent.height * 0.012)
            radius: height / 2
            color: Theme.alpha("#ffffff", 0.14)
        }
    }
    Rectangle {
        anchors.fill: parent
        visible: art.hasImage
        radius: art.radius
        color: Theme.surfaceSunken
        border.color: Theme.alpha("#ffffff", 0.08)
    }
    Image {
        id: image
        anchors.fill: parent
        anchors.margins: 1
        visible: art.hasImage
        source: art.cover
        asynchronous: true
        fillMode: Image.PreserveAspectCrop
        sourceSize.width: Math.ceil(width * Screen.devicePixelRatio)
        smooth: true
        mipmap: true
    }
    Rectangle {
        anchors.fill: parent
        radius: art.radius
        visible: art.dimmed
        color: Theme.alpha("#000000", 0.5)
    }
}
