import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Flickable {
    id: page
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    readonly property var choices: [
        { key: "auto", label: qsTr("Automatic (recommended)") },
        { key: "vulkan", label: qsTr("Graphics card (Vulkan)") },
        { key: "software", label: qsTr("Processor (software)") }
    ]

    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("Video")
            subtitle: qsTr("Applied when the next session starts")
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 18
                SectionTitle { text: qsTr("Rendering"); iconName: "monitor"; Layout.fillWidth: true }
                SettingRow {
                    Layout.fillWidth: true
                    title: qsTr("Who draws the picture")
                    description: qsTr("Automatic uses the graphics card when it has a suitable Vulkan driver, and the processor otherwise. The graphics card is much faster; the processor is the reference for comparing the picture.")
                    iconName: "cpu"
                    AppComboBox {
                        implicitWidth: 250
                        textRole: "label"
                        valueRole: "key"
                        model: page.choices
                        currentIndex: Math.max(0, page.choices.findIndex(c => c.key === Launcher.sessionSettings.renderer))
                        onActivated: Launcher.setSessionSetting("renderer", currentValue)
                    }
                }
                Text {
                    Layout.fillWidth: true
                    visible: Launcher.jobRenderer.length > 0
                    text: qsTr("Used by the last session: %1").arg(Launcher.jobRenderer)
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
            }
        }
    }
}
