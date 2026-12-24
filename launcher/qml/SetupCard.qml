import QtQuick
import QtQuick.Dialogs
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

// First setup: what is still missing before the console can start, and how to get it.
Card {
    id: card
    readonly property var steps: Launcher.system.setup || []
    readonly property bool complete: steps.every(step => step.done || step.optional)
    readonly property bool firmware: steps.every(step => step.done || (step.id !== "system" && step.id !== "data"))
    readonly property bool supported: (Launcher.system.tools || {}).supported === true
    readonly property bool busy: Launcher.jobRunning && Launcher.jobMode !== "setup"
    readonly property string toolsProblem: (Launcher.system.tools || {}).problem || ""

    function title(id) {
        switch (id) {
        case "compiler": return qsTr("Compiler")
        case "converter": return qsTr("Conversion tools")
        case "system": return qsTr("System software %1").arg(Launcher.system.version || "3.74")
        case "data": return qsTr("Fonts and dictionaries")
        case "preinstalled": return qsTr("System music (optional)")
        default: return qsTr("Virtual console")
        }
    }
    function description(step) {
        switch (step.id) {
        case "compiler":
            return step.done ? qsTr("Used to prepare the native code of each game")
                             : card.supported ? qsTr("Clang and its libraries, from their official pages. They install by themselves in the project folder.") : Theme.tr(card.toolsProblem)
        case "converter":
            return qsTr("Two free packages (2 MB) that read the firmware files. They install by themselves.")
        case "system":
            return qsTr("The full update file, 134 MB. It comes from Sony and stays on this computer.")
        case "data":
            return qsTr("Sony's separate system data file, 57 MB.")
        case "preinstalled":
            return qsTr("In a third file from Sony, 129 MB. Choose it with the others: a console created without it has no music.")
        default:
            return qsTr("A PCH-1000 with an empty memory card. The first start opens the original initial setup.")
        }
    }

    FileDialog {
        id: firmwareDialog
        title: qsTr("Choose the firmware files")
        fileMode: FileDialog.OpenFiles
        nameFilters: [Theme.tr("PS Vita firmware (*.PUP *.pup)"), Theme.tr("All files (*)")]
        onAccepted: Launcher.setup(selectedFiles)
    }
    ColumnLayout {
        anchors.fill: parent
        spacing: 16
        SectionTitle {
            text: qsTr("Initial setup")
            iconName: "wrench"
            hint: qsTr("Done once. The firmware files have the same name: choose or drop them together, in any order.")
            Layout.fillWidth: true
        }
        Repeater {
            model: card.steps
            delegate: SettingRow {
                id: row
                required property var modelData
                readonly property bool firmware: modelData.url.length > 0
                readonly property bool tool: !modelData.done && (modelData.id === "compiler" || modelData.id === "converter")
                readonly property bool installing: tool && Launcher.jobRunning && Launcher.jobMode === "setup"
                Layout.fillWidth: true
                title: card.title(modelData.id)
                description: card.description(modelData)
                iconName: modelData.done ? "check" : "alert"
                available: !modelData.done
                RowLayout {
                    spacing: 8
                    Badge { visible: row.modelData.done; text: qsTr("Done"); tone: Theme.success; small: true }
                    AppButton {
                        visible: !row.modelData.done && row.modelData.url.length > 0
                        text: qsTr("Download from Sony")
                        tooltip: row.modelData.url
                        compact: true
                        variant: "ghost"
                        onClicked: Launcher.openUrl(row.modelData.url)
                    }
                    AppButton {
                        visible: !row.modelData.done && row.firmware
                        text: qsTr("Choose files")
                        compact: true
                        available: !card.busy
                        reason: qsTr("Another job is running")
                        onClicked: firmwareDialog.open()
                    }
                    Badge { visible: row.installing; text: qsTr("Installing"); small: true }
                    AppButton {
                        visible: row.tool && !row.installing && (card.supported || row.modelData.id === "converter")
                        text: qsTr("Install")
                        iconName: "download"
                        compact: true
                        available: !Launcher.jobRunning
                        reason: qsTr("Another job is running")
                        onClicked: Launcher.setup([])
                    }
                    AppButton {
                        visible: !row.modelData.done && row.modelData.id === "console" && card.firmware
                        text: qsTr("Create")
                        compact: true
                        available: !Launcher.jobRunning
                        reason: qsTr("Another job is running")
                        onClicked: Launcher.setup([])
                    }
                }
            }
        }
    }
}
