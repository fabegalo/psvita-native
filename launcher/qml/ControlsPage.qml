import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// The fixed keys of the session window (src/runtime.cpp).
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
            subtitle: qsTr("Keys of the console window")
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
                            [qsTr("PS button"), "Home"]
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
                Text {
                    Layout.fillWidth: true
                    text: qsTr("The keys are fixed for now. Analog sticks, the rear touch pad and game controllers are not connected yet.")
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
            }
        }
    }
}
