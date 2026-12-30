import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// The console a session opens: its firmware, its state folder and its memory card.
Flickable {
    id: page
    signal navigate(int index)
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    readonly property var system: Launcher.system
    readonly property var firmware: system.firmware || null
    readonly property string chosen: Launcher.sessionSettings.console

    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("Console")
            subtitle: qsTr("%1 · Firmware %2").arg(Theme.modelName(Theme.currentModel())).arg(page.system.version || "3.74")
            AppButton { text: qsTr("Check again"); iconName: "refresh"; compact: true; busy: Launcher.checking; onClicked: Launcher.checkSystem() }
        }

        SetupCard {
            id: setup
            Layout.fillWidth: true
            visible: !complete
        }

        Card {
            Layout.fillWidth: true
            visible: !Launcher.checking && Launcher.problem.length > 0 && setup.complete
            SettingRow {
                anchors.fill: parent
                title: Theme.tr(Launcher.problem)
                description: qsTr("Diagnostics shows what was found on this computer.")
                iconName: "alert"
                RowLayout {
                    spacing: 8
                    AppButton {
                        visible: !Launcher.pythonFound && Launcher.pythonPath.length === 0
                        text: qsTr("Install")
                        iconName: "download"
                        compact: true
                        enabled: !Launcher.jobRunning
                        onClicked: Launcher.setup([])
                    }
                    AppButton {
                        text: qsTr("Diagnostics")
                        compact: true
                        onClicked: page.navigate(6)
                    }
                }
            }
        }

        Card {
            Layout.fillWidth: true
            visible: page.firmware !== null
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle { text: qsTr("Firmware"); iconName: "chip"; Layout.fillWidth: true }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("Version"); value: page.system.version || "" }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("Converted modules"); value: page.firmware ? page.firmware.path : ""; mono: true; copyable: true }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("System data (vs0)"); value: page.firmware ? page.firmware.vs0 : ""; mono: true; copyable: true }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("Fonts and dictionaries (sa0)"); value: page.firmware ? (page.firmware.sa0 || qsTr("Not found")) : ""; mono: true; copyable: !!(page.firmware && page.firmware.sa0) }
                InfoRow { Layout.fillWidth: true; labelWidth: 190; label: qsTr("Preinstalled data (pd0)"); value: page.firmware ? (page.firmware.pd0 || qsTr("Not found")) : ""; mono: true; copyable: !!(page.firmware && page.firmware.pd0) }
            }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle {
                    text: qsTr("Consoles")
                    iconName: "handheld"
                    hint: qsTr("Each one keeps its own user, settings and memory card")
                    Layout.fillWidth: true
                    AppButton {
                        visible: page.chosen.length > 0
                        text: qsTr("Choose automatically")
                        compact: true
                        variant: "ghost"
                        available: !Launcher.jobRunning
                        onClicked: Launcher.setSessionSetting("console", "")
                    }
                }
                Repeater {
                    model: page.system.consoles || []
                    delegate: Rectangle {
                        id: row
                        required property var modelData
                        readonly property bool current: modelData.id === page.system.console
                        Layout.fillWidth: true
                        implicitHeight: 60
                        radius: Theme.radius
                        color: current ? Theme.alpha(Theme.accent, 0.1) : Theme.surfaceSunken
                        border.color: current ? Theme.alpha(Theme.accentBright, 0.5) : Theme.border
                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 8
                            spacing: 12
                            Icon { name: "handheld"; size: 22; color: row.current ? Theme.accentBright : Theme.textMuted }
                            Column {
                                Layout.fillWidth: true
                                spacing: 3
                                Text { width: parent.width; text: row.modelData.id; textFormat: Text.PlainText; color: Theme.text; font.pixelSize: Theme.bodySize - 1; font.weight: Font.DemiBold; elide: Text.ElideRight }
                                Text {
                                    width: parent.width
                                    text: row.modelData.problem ? Theme.tr(row.modelData.problem) : Theme.modelName(row.modelData.model) + " · " + (
                                        !row.modelData.card ? qsTr("No memory card: games cannot be installed here")
                                        : row.modelData.titles.length > 0 ? qsTr("Memory card · %1 game(s): %2").arg(row.modelData.titles.length).arg(row.modelData.titles.join(", "))
                                        : qsTr("Memory card · no games"))
                                    color: row.modelData.problem ? Theme.danger : Theme.textFaint
                                    font.pixelSize: Theme.captionSize
                                    elide: Text.ElideRight
                                }
                            }
                            Badge { visible: row.current; text: page.chosen.length > 0 ? qsTr("In use") : qsTr("In use · automatic"); tone: Theme.accentBright; small: true }
                            AppButton {
                                visible: !row.current
                                text: qsTr("Use")
                                compact: true
                                available: !Launcher.jobRunning && !row.modelData.problem
                                reason: Launcher.jobRunning ? qsTr("Close the running session first") : ""
                                onClicked: Launcher.setSessionSetting("console", row.modelData.id)
                            }
                            IconButton { iconName: "folder"; tooltip: qsTr("Open folder"); onClicked: Launcher.openFolder(row.modelData.path) }
                        }
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: (page.system.consoles || []).length === 0 && !Launcher.checking
                    text: qsTr("No console profile was found under .local/consoles.")
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
                SettingRow {
                    Layout.fillWidth: true
                    visible: setup.firmware
                    title: qsTr("New console")
                    description: qsTr("Starts empty, with its own memory card. The original initial setup opens the first time.")
                    iconName: "handheld"
                    RowLayout {
                        spacing: 8
                        Repeater {
                            model: ["pch-1000", "pch-2000", "vte-1000"]
                            delegate: AppButton {
                                required property string modelData
                                text: Theme.modelName(modelData)
                                compact: true
                                available: !Launcher.jobRunning
                                reason: qsTr("Another job is running")
                                onClicked: Launcher.createConsole(modelData)
                            }
                        }
                    }
                }
            }
        }
    }
}
