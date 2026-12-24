import QtQuick
import NativeLauncher

// The launcher's mark (assets/app-icon.svg): a handheld outline with a blue screen on a navy tile.
Item {
    id: mark
    property real size: 38
    width: size
    height: size

    Rectangle {
        anchors.fill: parent
        radius: mark.size * 0.26
        gradient: Gradient {
            GradientStop { position: 0; color: "#1a2236" }
            GradientStop { position: 1; color: "#05070d" }
        }
        border.color: Theme.alpha(Theme.accent, 0.75)
        border.width: Math.max(1, mark.size / 38)
    }
    Rectangle {
        x: mark.size * 0.117
        y: mark.size * 0.336
        width: mark.size * 0.766
        height: mark.size * 0.328
        radius: height / 2
        color: "#0b0f17"
        border.color: Theme.highlight
        border.width: Math.max(1, mark.size * 0.023)
        Rectangle {
            anchors.centerIn: parent
            width: mark.size * 0.39
            height: mark.size * 0.22
            radius: Math.max(1, mark.size * 0.023)
            color: Theme.accent
        }
    }
}
