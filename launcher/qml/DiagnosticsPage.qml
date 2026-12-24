import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// Host, tools and data locations: what preparation and sessions depend on.
Flickable {
    id: page
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    readonly property string report: [
        Launcher.brand.name + " " + Launcher.version,
        qsTr("Host") + ": " + Launcher.platformName,
    ].concat(Launcher.tools.map(t => t.name + ": " + (t.found ? t.version : qsTr("missing"))))
     .concat([qsTr("Problem") + ": " + (Launcher.problem || "-")]).join("\n")

    FileDialog {
        id: pythonDialog
        title: qsTr("Choose the Python interpreter")
        onAccepted: Launcher.setPythonPath(selectedFile)
    }
    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("Diagnostics")
            subtitle: qsTr("What preparation and native sessions need on this computer")
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle {
                    text: qsTr("Host")
                    iconName: "monitor"
                    Layout.fillWidth: true
                    AppButton { text: qsTr("Copy report"); iconName: "copy"; compact: true; variant: "ghost"; onClicked: Launcher.copyText(page.report) }
                }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("System"); value: Launcher.platformName }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("Project checkout"); value: Launcher.root; mono: true; copyable: true }
            }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 16
                SectionTitle {
                    text: qsTr("Preparation tools")
                    iconName: "wrench"
                    hint: qsTr("Installed by the launcher in the project folder")
                    Layout.fillWidth: true
                    AppButton {
                        text: qsTr("Check again")
                        iconName: "refresh"
                        compact: true
                        busy: Launcher.checking
                        onClicked: Launcher.checkSystem()
                    }
                }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("Prepare translates the ARM code and the shaders to C++ offline and compiles them; a running session never invokes a compiler. The native runtime is built from the project whenever its sources change.")
                    color: Theme.textMuted
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
                Repeater {
                    model: Launcher.tools
                    delegate: Rectangle {
                        required property var modelData
                        Layout.fillWidth: true
                        implicitHeight: 52
                        radius: Theme.radius
                        color: Theme.surfaceSunken
                        border.color: Theme.border
                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 12
                            Icon { name: modelData.found ? "check-circle" : "x-circle"; size: 18; stroke: 2; color: modelData.found ? Theme.success : Theme.danger }
                            Text { Layout.preferredWidth: 90; text: modelData.name; color: Theme.text; font.pixelSize: Theme.bodySize - 1; font.weight: Font.DemiBold }
                            Column {
                                Layout.fillWidth: true
                                spacing: 2
                                Text { width: parent.width; text: modelData.found ? modelData.version : qsTr("Not found"); color: modelData.found ? Theme.textMuted : Theme.danger; font.pixelSize: Theme.captionSize + 1; elide: Text.ElideRight }
                                Text { width: parent.width; visible: modelData.found; text: modelData.path; color: Theme.textFaint; font.family: Launcher.monoFamily; font.pixelSize: Theme.captionSize; elide: Text.ElideMiddle }
                            }
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: !Launcher.checking && Launcher.problem.length > 0
                    text: Theme.tr(Launcher.problem)
                    color: Theme.warning
                    font.pixelSize: Theme.bodySize - 1
                    wrapMode: Text.WordWrap
                }
                SettingRow {
                    Layout.fillWidth: true
                    title: qsTr("Python interpreter")
                    description: Launcher.pythonPath.length > 0 ? Launcher.pythonPath : qsTr("Automatic: the one on this computer, or the launcher's own")
                    iconName: "code"
                    Row {
                        spacing: 8
                        AppButton { text: qsTr("Choose…"); compact: true; onClicked: pythonDialog.open() }
                        AppButton { visible: Launcher.pythonPath.length > 0; text: qsTr("Automatic"); compact: true; variant: "ghost"; onClicked: Launcher.clearPythonPath() }
                    }
                }
            }
        }
    }
}
