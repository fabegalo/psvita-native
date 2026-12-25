import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// The fixed controls of the session window (src/host.cpp).
Flickable {
    id: page
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("Controls")
            subtitle: qsTr("Keys and buttons of the console window")
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 14
                SectionTitle { text: qsTr("Keyboard and mouse"); iconName: "key"; Layout.fillWidth: true }
                GridLayout {
                    Layout.fillWidth: true
                    columns: 2
                    columnSpacing: 28
                    rowSpacing: 10
                    Repeater {
                        model: [
                            [qsTr("Touch screen"), qsTr("Mouse: click and drag")], [qsTr("D-pad"), qsTr("Arrow keys")],
                            [qsTr("Cross ✕"), "Z"], [qsTr("Circle ○"), "X"], [qsTr("Square □"), "C"], [qsTr("Triangle △"), "V"],
                            [qsTr("L trigger"), "Q"], [qsTr("R trigger"), "E"], ["START", "Enter"], ["SELECT", qsTr("Space")],
                            [qsTr("PS button"), "Home"], [qsTr("Left stick"), "W A S D"], [qsTr("Right stick"), "I J K L"]
                        ]
                        RowLayout {
                            required property var modelData
                            Layout.fillWidth: true
                            Layout.preferredWidth: 1
                            Text { Layout.fillWidth: true; text: modelData[0]; color: Theme.textMuted; font.pixelSize: Theme.bodySize - 1; elide: Text.ElideRight }
                            Badge { text: modelData[1]; tone: Theme.highlight }
                        }
                    }
                }
            }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 14
                SectionTitle { text: qsTr("Game controller"); iconName: "gamepad"; Layout.fillWidth: true }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("Xbox, PlayStation, 8BitDo and similar controllers work as soon as they are connected, also during a game. The buttons keep their places on the console: the lower one is Cross. L1 and L2 are both L, R1 and R2 are both R, and the central button is PS.")
                    color: Theme.textMuted
                    font.pixelSize: Theme.bodySize - 1
                    wrapMode: Text.WordWrap
                }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("The controls are fixed for now, and the rear touch pad is not connected yet.")
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
            }
        }
    }
}
