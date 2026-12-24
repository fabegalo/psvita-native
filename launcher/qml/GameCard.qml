import QtQuick
import NativeLauncher
import NativeLauncher.Backend

Item {
    id: card
    property string entryId: ""
    property string title: ""
    property string region: ""
    property string cover: ""
    property string caption: ""
    property string status: "pending"
    property bool favorite: false
    property bool selected: false
    property bool running: false
    signal activated()
    signal opened()
    signal actRequested()

    readonly property bool hovered: mouse.containsMouse || playMouse.containsMouse
    readonly property var actionState: Launcher.revision >= 0 ? Launcher.actions(entryId) : ({})
    // Space the hover lift and glow ring draw outside the card; clipping views must leave this free.
    readonly property int bleed: 10

    implicitHeight: coverArt.height + info.anchors.topMargin + info.implicitHeight
    Accessible.role: Accessible.ListItem
    Accessible.name: title + ", " + Theme.statusLabel(status)

    Item {
        id: lift
        width: parent.width
        height: parent.height
        y: card.hovered && !Theme.reduceMotion ? -4 : 0
        Behavior on y { NumberAnimation { duration: Theme.normal; easing.type: Easing.OutCubic } }

        Rectangle {
            x: -6; y: -6
            width: coverArt.width + 12
            height: coverArt.height + 12
            radius: Theme.radius + 6
            color: card.selected ? Theme.alpha(Theme.accent, 0.18) : "transparent"
            border.width: card.selected ? 3 : 2
            border.color: card.selected ? Theme.accentBright : Theme.alpha(Theme.accentBright, 0.6)
            visible: card.selected || card.hovered
        }
        CoverArt {
            id: coverArt
            width: parent.width
            height: Math.round(width * aspect)
            cover: card.cover
            title: card.title
            region: Theme.regionShort(card.region)
            caption: card.caption
            dimmed: ["unsupported", "invalid", "missing"].includes(card.status)
        }
        Row {
            anchors.top: coverArt.top
            anchors.right: coverArt.right
            anchors.margins: 8
            spacing: 6
            Rectangle {
                visible: card.running
                width: 22; height: 22; radius: 11
                color: Theme.alpha("#000000", 0.55)
                Spinner { anchors.centerIn: parent; size: 14; color: Theme.highlight }
            }
            Rectangle {
                visible: card.favorite
                width: 22; height: 22; radius: 11
                color: Theme.alpha("#000000", 0.55)
                Icon { anchors.centerIn: parent; name: "star"; size: 13; stroke: 2.2; color: Theme.warning }
            }
        }
        // The entry's next step: install, prepare or play.
        Rectangle {
            id: playButton
            readonly property bool available: !Launcher.jobRunning && nextAction !== "" && nextAction !== "setup"
            readonly property string nextAction: Theme.nextAction(card.actionState)
            visible: card.hovered && available
            width: 48; height: 48; radius: 24
            anchors.centerIn: coverArt
            gradient: Gradient {
                GradientStop { position: 0; color: playMouse.containsMouse ? Theme.accentAlt : Theme.accentMid }
                GradientStop { position: 1; color: Theme.accent }
            }
            border.color: Theme.alpha("#ffffff", 0.5)
            Icon {
                anchors.centerIn: parent
                name: Theme.actionIcon(playButton.nextAction)
                size: 24
                color: "#ffffff"
                stroke: 2
            }
            MouseArea {
                id: playMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: card.actRequested()
            }
        }
        Column {
            id: info
            anchors.top: coverArt.bottom
            anchors.topMargin: 10
            width: parent.width
            spacing: 4
            Text {
                width: parent.width
                text: card.title
                color: Theme.text
                font.pixelSize: Theme.bodySize
                font.weight: Font.DemiBold
                elide: Text.ElideRight
            }
            Row {
                width: parent.width
                spacing: 6
                StatusBadge { status: card.status; small: true; width: Math.min(implicitWidth, parent.width) }
            }
        }
    }
    MouseArea {
        id: mouse
        anchors.fill: parent
        z: -1
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: card.activated()
        onDoubleClicked: card.opened()
    }
}
