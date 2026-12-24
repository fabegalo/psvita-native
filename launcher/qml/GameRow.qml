import QtQuick
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Rectangle {
    id: row
    property string entryId: ""
    property string title: ""
    property string headerTitle: ""
    property string region: ""
    property string cover: ""
    property string status: "pending"
    property var badges: []
    property bool favorite: false
    property bool selected: false
    property bool running: false
    property real lastPlayed: 0
    signal activated()
    signal opened()
    signal actRequested()

    readonly property var actionState: Launcher.revision >= 0 ? Launcher.actions(entryId) : ({})
    implicitHeight: 68
    radius: Theme.radius
    color: selected ? Theme.alpha(Theme.accent, 0.14) : mouse.containsMouse ? Theme.surfaceHover : Theme.surface
    border.color: selected ? Theme.alpha(Theme.accentBright, 0.55) : Theme.border
    Behavior on color { ColorAnimation { duration: Theme.fast } }

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: 10
        anchors.rightMargin: 12
        spacing: 14
        CoverArt {
            Layout.preferredWidth: 32
            Layout.preferredHeight: Math.round(32 * aspect)
            radius: 5
            cover: row.cover
            title: row.title
            caption: row.badges.length > 0 ? row.badges[0] : ""
            compact: true
            dimmed: ["unsupported", "invalid", "missing"].includes(row.status)
        }
        Column {
            Layout.fillWidth: true
            spacing: 4
            Row {
                spacing: 8
                width: parent.width
                Text {
                    text: row.title
                    color: Theme.text
                    font.pixelSize: Theme.bodySize
                    font.weight: Font.DemiBold
                    elide: Text.ElideRight
                    width: Math.min(implicitWidth, parent.width - 30)
                }
                Icon { visible: row.favorite; name: "star"; size: 14; stroke: 2.2; color: Theme.warning; anchors.verticalCenter: parent.verticalCenter }
            }
            Text {
                width: parent.width
                text: [row.headerTitle, Theme.regionName(row.region), row.badges.join(" · ")].filter(s => s && s.length > 0).join("   ·   ")
                color: Theme.textFaint
                font.pixelSize: Theme.captionSize
                elide: Text.ElideRight
            }
        }
        Text {
            Layout.preferredWidth: 150
            visible: row.width > 760
            horizontalAlignment: Text.AlignRight
            text: row.lastPlayed > 0 ? Launcher.formatDate(row.lastPlayed) : qsTr("Never played")
            color: Theme.textFaint
            font.pixelSize: Theme.captionSize
            elide: Text.ElideRight
        }
        StatusBadge { status: row.status; small: true }
        Item {
            Layout.preferredWidth: 32
            Layout.preferredHeight: 32
            Spinner { visible: row.running; anchors.centerIn: parent; size: 18 }
            IconButton {
                visible: !row.running
                anchors.centerIn: parent
                size: 32
                readonly property string nextAction: Theme.nextAction(row.actionState)
                iconName: Theme.actionIcon(nextAction)
                tooltip: nextAction ? Theme.actionLabel(nextAction) : Theme.tr(row.actionState.reason)
                available: !Launcher.jobRunning && nextAction !== ""
                tint: Theme.accentBright
                onClicked: row.actRequested()
            }
        }
    }
    MouseArea {
        id: mouse
        anchors.fill: parent
        z: -1
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: row.activated()
        onDoubleClicked: row.opened()
    }
}
