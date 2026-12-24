import QtQuick
import NativeLauncher

// Thin progress bar; a negative value shows an indeterminate sweep.
Rectangle {
    id: bar
    property real value: -1
    property color tone: Theme.accentBright
    implicitHeight: 4
    radius: height / 2
    color: Theme.alpha(tone, 0.14)
    clip: true

    Rectangle {
        visible: bar.value >= 0
        height: parent.height
        radius: parent.radius
        width: parent.width * Math.max(0, Math.min(1, bar.value))
        gradient: Gradient {
            orientation: Gradient.Horizontal
            GradientStop { position: 0; color: Theme.accent }
            GradientStop { position: 1; color: bar.tone }
        }
        Behavior on width { NumberAnimation { duration: Theme.normal } }
    }
    Rectangle {
        id: sweep
        visible: bar.value < 0
        height: parent.height
        radius: parent.radius
        width: parent.width * 0.3
        color: bar.tone
        opacity: 0.85
        NumberAnimation on x {
            from: -sweep.width
            to: bar.width
            duration: 1300
            loops: Animation.Infinite
            running: sweep.visible && !Theme.reduceMotion
        }
    }
}
