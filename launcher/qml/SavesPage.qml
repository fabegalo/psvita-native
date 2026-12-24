import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// Save data the games wrote to the memory card of the console in use.
Flickable {
    id: page
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    readonly property var saves: Launcher.saves
    property string exporting: ""

    FolderDialog {
        id: exportDialog
        title: qsTr("Export the save to a folder")
        onAccepted: Launcher.exportSave(page.exporting, selectedFolder)
    }
    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("Saves")
            subtitle: qsTr("Memory card of the console %1").arg(Launcher.system.console || "—")
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle {
                    text: qsTr("Saved games")
                    iconName: "memory"
                    hint: page.saves.length > 0 ? qsTr("%1 save(s)").arg(page.saves.length) : ""
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.saves
                    delegate: Rectangle {
                        id: row
                        required property var modelData
                        Layout.fillWidth: true
                        implicitHeight: 64
                        radius: Theme.radius
                        color: Theme.surfaceSunken
                        border.color: Theme.border
                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 8
                            spacing: 12
                            Rectangle {
                                Layout.preferredWidth: 44
                                Layout.preferredHeight: 44
                                radius: 4
                                color: Theme.bg
                                clip: true
                                Image { anchors.fill: parent; source: Launcher.fileUrl(row.modelData.icon); fillMode: Image.PreserveAspectFit; visible: source.toString().length > 0 }
                                Icon { anchors.centerIn: parent; name: "memory"; size: 20; color: Theme.textFaint; visible: row.modelData.icon.length === 0 }
                            }
                            Column {
                                Layout.fillWidth: true
                                spacing: 3
                                Text { width: parent.width; text: row.modelData.title; color: Theme.text; font.pixelSize: Theme.bodySize - 1; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                Text {
                                    width: parent.width
                                    text: [row.modelData.name, Launcher.formatSize(row.modelData.size), Launcher.formatDate(row.modelData.modified)].filter(s => s.length > 0).join("  ·  ")
                                    color: Theme.textFaint
                                    font.pixelSize: Theme.captionSize
                                    elide: Text.ElideRight
                                }
                            }
                            IconButton { iconName: "upload"; tooltip: qsTr("Export"); onClicked: { page.exporting = row.modelData.name; exportDialog.open() } }
                        }
                    }
                }
                EmptyState {
                    Layout.fillWidth: true
                    visible: page.saves.length === 0
                    iconName: "memory"
                    title: qsTr("No saves yet")
                    message: qsTr("Games write their save data to the memory card while you play.")
                }
            }
        }

        Text {
            Layout.fillWidth: true
            text: qsTr("Exporting copies the save data exactly as the game left it and never overwrites a folder. Putting save data back on the card is not supported yet.")
            color: Theme.textFaint
            font.pixelSize: Theme.captionSize + 1
            wrapMode: Text.WordWrap
        }
    }
}
