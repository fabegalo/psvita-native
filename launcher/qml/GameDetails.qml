import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Rectangle {
    id: panel
    property string entryId: ""
    signal closeRequested()
    signal act()

    readonly property var entry: Launcher.revision >= 0 && entryId.length > 0 ? Launcher.entry(entryId) : ({})
    readonly property var actions: Launcher.revision >= 0 && entryId.length > 0 ? Launcher.actions(entryId) : ({})
    // A game's save folder is named after its product code.
    readonly property var saves: (entry.headerTitle || "").length > 0 ? Launcher.saves.filter(s => s.name === entry.headerTitle) : []
    readonly property string nextAction: Theme.nextAction(actions)
    readonly property bool thisJob: Launcher.jobVisible && Launcher.jobEntryId === actions.target
    property bool editing: false

    radius: Theme.radiusLarge
    color: Theme.surface
    border.color: Theme.border
    onEntryIdChanged: editing = false

    ConfirmDialog {
        id: removeDialog
        title: qsTr("Remove “%1” from the library?").arg(panel.entry.title || "")
        message: qsTr("Only the library entry is removed. The files, their save data and the prepared code stay on disk.")
        confirmText: qsTr("Remove")
        destructive: true
        onConfirmed: Launcher.removeEntry(panel.entryId)
    }

    Flickable {
        anchors.fill: parent
        anchors.margins: 1
        contentHeight: body.implicitHeight + 40
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.vertical: AppScrollBar {}

        ColumnLayout {
            id: body
            x: 20
            y: 18
            width: parent.width - 40
            spacing: 16

            RowLayout {
                Layout.fillWidth: true
                Text {
                    Layout.fillWidth: true
                    text: Theme.systemName(panel.entry.system || "").toUpperCase()
                    color: Theme.highlight
                    font.pixelSize: 11
                    font.weight: Font.Bold
                    font.letterSpacing: 1.4
                }
                IconButton { iconName: "x"; size: 30; tooltip: qsTr("Close"); onClicked: panel.closeRequested() }
            }

            Image {
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: panel.height < 540 ? 72 : 112
                Layout.preferredHeight: Layout.preferredWidth
                source: panel.entry.cover || ""
                visible: status === Image.Ready
                fillMode: Image.PreserveAspectFit
            }

            // Title, editable
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                Text {
                    visible: !panel.editing
                    Layout.fillWidth: true
                    text: panel.entry.title || ""
                    color: Theme.text
                    font.pixelSize: Theme.titleSize + 2
                    font.weight: Font.Bold
                    wrapMode: Text.WordWrap
                }
                TextField {
                    id: titleField
                    visible: panel.editing
                    Layout.fillWidth: true
                    text: panel.entry.title || ""
                    color: Theme.text
                    font.pixelSize: Theme.subtitleSize
                    selectByMouse: true
                    background: Rectangle { radius: Theme.radius; color: Theme.surfaceHigh; border.color: Theme.alpha(Theme.highlight, 0.6) }
                    onAccepted: { Launcher.renameEntry(panel.entryId, text); panel.editing = false }
                    Keys.onEscapePressed: panel.editing = false
                }
                IconButton {
                    iconName: panel.editing ? "check" : "pencil"
                    size: 30
                    tooltip: panel.editing ? qsTr("Save title") : qsTr("Rename")
                    onClicked: {
                        if (panel.editing) Launcher.renameEntry(panel.entryId, titleField.text)
                        else { titleField.text = panel.entry.title; titleField.forceActiveFocus() }
                        panel.editing = !panel.editing
                    }
                }
            }
            Flow {
                Layout.fillWidth: true
                spacing: 6
                StatusBadge { status: panel.entry.status || "pending" }
                Badge { visible: (panel.entry.region || "").length > 0; text: Theme.regionName(panel.entry.region || ""); iconName: "globe" }
            }
            Text {
                Layout.fillWidth: true
                visible: text.length > 0
                text: panel.actions.needsSetup ? Theme.tr(panel.actions.reason) : Theme.statusDescription(panel.entry)
                color: ["unsupported", "invalid", "missing"].includes(panel.entry.status) ? Theme.statusColor(panel.entry.status) : Theme.textMuted
                font.pixelSize: Theme.captionSize + 1
                wrapMode: Text.WordWrap
                lineHeight: 1.2
            }

            // Actions
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 10
                visible: panel.entry.kind === "game"
                AppButton {
                    Layout.fillWidth: true
                    text: panel.nextAction ? Theme.actionLabel(panel.nextAction) : qsTr("Play")
                    iconName: panel.nextAction ? Theme.actionIcon(panel.nextAction) : "play"
                    variant: "primary"
                    available: !Launcher.jobRunning && panel.nextAction !== ""
                    busy: panel.thisJob && Launcher.jobRunning && Launcher.jobMode !== "play"
                    reason: Theme.tr(panel.actions.reason || "")
                    onClicked: panel.act()
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    AppButton {
                        id: prepareAgain
                        Layout.fillWidth: true
                        visible: panel.nextAction === "play" && panel.actions.installed === true
                        text: qsTr("Prepare again")
                        iconName: "bolt"
                        busy: panel.thisJob && Launcher.jobRunning && Launcher.jobMode === "prepare"
                        available: panel.actions.canPrepare === true
                        reason: Theme.tr(panel.actions.reason || "")
                        tooltip: qsTr("Translates the console and the game to native code offline, without starting them")
                        onClicked: Launcher.prepare(panel.entryId)
                    }
                    Item { Layout.fillWidth: true; visible: !prepareAgain.visible }
                    IconButton {
                        iconName: "star"
                        checked: panel.entry.favorite === true
                        tooltip: panel.entry.favorite ? qsTr("Remove from favorites") : qsTr("Add to favorites")
                        onClicked: Launcher.setFavorite(panel.entryId, !panel.entry.favorite)
                    }
                    IconButton { iconName: "folder"; tooltip: qsTr("Show file"); onClicked: Launcher.openFolder(panel.entry.location) }
                    IconButton { iconName: "refresh"; tooltip: qsTr("Identify again"); available: !panel.thisJob || !Launcher.jobRunning; onClicked: Launcher.reidentify(panel.entryId) }
                    IconButton { iconName: "trash"; tooltip: qsTr("Remove from library"); available: !(panel.thisJob && Launcher.jobRunning); tint: Theme.danger; onClicked: removeDialog.open() }
                }
            }

            // Live job for this entry
            Rectangle {
                Layout.fillWidth: true
                visible: panel.thisJob
                implicitHeight: jobColumn.implicitHeight + 24
                radius: Theme.radius
                color: Theme.surfaceSunken
                border.color: Theme.alpha(Theme.accentBright, 0.35)
                ColumnLayout {
                    id: jobColumn
                    anchors.fill: parent
                    anchors.margins: 12
                    spacing: 8
                    RowLayout {
                        Layout.fillWidth: true
                        Spinner { visible: Launcher.jobRunning; size: 14 }
                        Text {
                            Layout.fillWidth: true
                            text: Launcher.jobRunning ? Theme.tr(Launcher.jobStage) : Theme.tr(Launcher.jobMessage)
                            color: Theme.text
                            font.pixelSize: Theme.captionSize + 1
                            font.weight: Font.DemiBold
                            wrapMode: Text.WordWrap
                        }
                    }
                    ProgressLine { Layout.fillWidth: true; visible: Launcher.jobRunning; value: Launcher.jobProgress }
                }
            }

            SectionTitle { text: qsTr("History"); iconName: "clock"; Layout.fillWidth: true; Layout.topMargin: 6 }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 8
                InfoRow { Layout.fillWidth: true; label: qsTr("Added"); value: Launcher.formatDate(panel.entry.added || 0) }
                InfoRow { Layout.fillWidth: true; label: qsTr("Last played"); value: panel.entry.lastPlayed > 0 ? Launcher.formatDate(panel.entry.lastPlayed) : qsTr("Never") }
                InfoRow { Layout.fillWidth: true; label: qsTr("Sessions"); value: String(panel.entry.playCount || 0) }
                InfoRow { Layout.fillWidth: true; label: qsTr("Last prepared"); value: panel.entry.preparedAt > 0 ? Launcher.formatDate(panel.entry.preparedAt) : qsTr("Not yet") }
                InfoRow { Layout.fillWidth: true; label: qsTr("Last result"); value: Theme.resultLabel(panel.entry.lastResult || "") }
            }

            SectionTitle { text: qsTr("Game"); iconName: "gamepad"; Layout.fillWidth: true; Layout.topMargin: 6; visible: (panel.entry.details || []).length > 0 }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 8
                Repeater {
                    model: panel.entry.details || []
                    InfoRow {
                        required property var modelData
                        Layout.fillWidth: true
                        label: Theme.tr(modelData.label)
                        value: Theme.tr(modelData.value)
                        mono: modelData.mono === true
                        copyable: modelData.mono === true
                    }
                }
            }

            SectionTitle { text: qsTr("Save data"); iconName: "memory"; Layout.fillWidth: true; Layout.topMargin: 6; visible: panel.entry.kind === "game" }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 8
                visible: panel.entry.kind === "game"
                Repeater {
                    model: panel.saves
                    InfoRow {
                        required property var modelData
                        Layout.fillWidth: true
                        label: Launcher.formatSize(modelData.size)
                        value: Launcher.formatDate(modelData.modified)
                    }
                }
                Text {
                    Layout.fillWidth: true
                    text: panel.saves.length === 0 ? qsTr("No save data yet. The game writes it to the memory card while you play.")
                                                   : qsTr("Export it from the Saves page.")
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize
                    wrapMode: Text.WordWrap
                }
            }

            SectionTitle { text: qsTr("File"); iconName: "file"; Layout.fillWidth: true; Layout.topMargin: 6 }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 8
                InfoRow { Layout.fillWidth: true; label: qsTr("Location"); value: panel.entry.location || ""; mono: true; copyable: true }
                InfoRow { Layout.fillWidth: true; label: qsTr("Size"); visible: !panel.actions.installed; value: panel.entry.size > 0 ? Launcher.formatSize(panel.entry.size) : "" }
            }
            Text {
                Layout.fillWidth: true
                Layout.topMargin: 4
                text: qsTr("The original files are only read. Prepared code, the memory card and the console state stay in the project's .local folder.")
                color: Theme.textFaint
                font.pixelSize: Theme.captionSize
                wrapMode: Text.WordWrap
            }
        }
    }
}
