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

    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: Math.min(page.width - Theme.pagePadding * 2, 980)
        spacing: 22

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Math.max(140, Math.min(240, width / Launcher.brand.bannerAspect))
            radius: Theme.radiusLarge
            color: Theme.surfaceSunken
            clip: true
            border.color: Theme.border
            Image {
                anchors.fill: parent
                anchors.margins: 1
                source: "qrc:/assets/banner.webp"
                fillMode: Image.PreserveAspectCrop
                verticalAlignment: Image.AlignVCenter
                asynchronous: true
                mipmap: true
                sourceSize.width: Math.ceil(width * Screen.devicePixelRatio)
            }
        }
        Text {
            Layout.fillWidth: true
            text: qsTr("Concept artwork from the project README, not a runtime screenshot.")
            color: Theme.textFaint
            font.pixelSize: Theme.captionSize
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 16
            BrandMark { size: 56 }
            Column {
                Layout.fillWidth: true
                spacing: 4
                Text { text: Launcher.brand.name; color: Theme.text; font.pixelSize: Theme.headlineSize; font.weight: Font.Bold }
                Text {
                    text: qsTr("Version %1 · %2").arg(Launcher.version).arg(Launcher.platformName)
                    color: Theme.textMuted
                    font.pixelSize: Theme.bodySize
                }
            }
            AppButton { text: qsTr("Source code"); iconName: "external"; onClicked: Launcher.openUrl(Launcher.brand.repository) }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle { text: qsTr("What this launcher does"); iconName: "sparkles"; Layout.fillWidth: true }
                Repeater {
                    model: [
                        qsTr("Keeps a library of your own packages, installed games and homebrew, referenced where they are. Originals are only read."),
                        qsTr("Identifies each file with the project's own importer, the same code the CLI uses."),
                        qsTr("Install decrypts a package offline with its own license and puts the game on the console's memory card."),
                        qsTr("Prepare translates the original home screen and the game to native code; Play starts them in their own window."),
                        qsTr("The home screen you see is the original one from the firmware. The launcher never imitates it.")
                    ]
                    delegate: RowLayout {
                        required property string modelData
                        Layout.fillWidth: true
                        spacing: 12
                        Rectangle { Layout.alignment: Qt.AlignTop; Layout.topMargin: 6; width: 6; height: 6; radius: 3; color: Theme.highlight }
                        Text { Layout.fillWidth: true; text: modelData; color: Theme.textMuted; font.pixelSize: Theme.bodySize - 1; wrapMode: Text.WordWrap; lineHeight: 1.2 }
                    }
                }
            }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 12
                SectionTitle { text: qsTr("Status"); iconName: "alert"; Layout.fillWidth: true }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("Experimental research. Imported, prepared, rendered and playable are separate states; no game is certified. See the compatibility page for what was actually measured on each system.")
                    color: Theme.textMuted
                    font.pixelSize: Theme.bodySize - 1
                    wrapMode: Text.WordWrap
                    lineHeight: 1.2
                }
                Flow {
                    Layout.fillWidth: true
                    spacing: 10
                    AppButton { text: "README"; iconName: "book"; compact: true; onClicked: Launcher.openProjectFile(Launcher.language === "pt-BR" ? "README.pt-BR.md" : "README.md") }
                    AppButton { text: qsTr("Architecture"); iconName: "layers"; compact: true; onClicked: Launcher.openProjectFile("docs/architecture.md") }
                    AppButton { text: qsTr("Compatibility"); iconName: "check-circle"; compact: true; onClicked: Launcher.openProjectFile("docs/compatibility.md") }
                    AppButton { text: qsTr("Third-party notices"); iconName: "file"; compact: true; onClicked: Launcher.openProjectFile("THIRD_PARTY_NOTICES.md") }
                }
            }
        }

        Card {
            Layout.fillWidth: true
            ColumnLayout {
                anchors.fill: parent
                spacing: 10
                SectionTitle { text: qsTr("Licenses"); iconName: "shield"; Layout.fillWidth: true }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("Project code, this launcher and its artwork: BSD-3-Clause. The interface uses Qt 6 (Core, Gui, Qml, Quick, Quick Controls, Svg) under the LGPL-3.0, linked dynamically; the Qt libraries can be replaced. The other components are listed in the third-party notices. No game, firmware, key, save data or translated game code is distributed.")
                    color: Theme.textMuted
                    font.pixelSize: Theme.bodySize - 1
                    wrapMode: Text.WordWrap
                    lineHeight: 1.2
                }
                Text {
                    Layout.fillWidth: true
                    text: qsTr("No affiliation with the console manufacturer or with the reference projects.")
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize + 1
                    wrapMode: Text.WordWrap
                }
            }
        }
    }
}
