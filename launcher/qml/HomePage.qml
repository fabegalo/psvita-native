import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Flickable {
    id: page
    signal navigate(int index)
    signal showGame(string id)
    signal requestImport()
    signal act(string id)

    readonly property bool shortWindow: height < 700
    contentHeight: column.implicitHeight + Theme.pagePadding * 2
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: AppScrollBar {}

    readonly property string bootId: "vita:" + Launcher.selectedGame
    readonly property var game: Launcher.revision >= 0 ? Launcher.entry(Launcher.selectedGame) : ({})
    readonly property var consoleAction: Launcher.revision >= 0 ? Launcher.actions(bootId) : ({})
    readonly property string nextAction: Theme.nextAction(consoleAction)
    readonly property bool checking: Launcher.checking && !Launcher.system.version
    readonly property bool blocked: !checking && !Launcher.jobRunning && nextAction === ""

    ColumnLayout {
        id: column
        x: Theme.pagePadding
        y: Theme.pagePadding
        width: page.width - Theme.pagePadding * 2
        spacing: page.shortWindow ? 14 : 20

        PageHeader {
            Layout.fillWidth: true
            title: qsTr("My PS Vita")
            AppButton {
                text: qsTr("Add games")
                iconName: "plus"
                onClicked: page.requestImport()
            }
        }

        Rectangle {
            id: hero
            Layout.fillWidth: true
            implicitHeight: Math.max(page.shortWindow ? 166 : 202, boot.implicitHeight + 48)
            color: "#0a1c34"
            radius: Theme.radiusLarge
            border.color: "#204779"

            // Reuse only the console illustration from the project banner.
            Item {
                anchors.right: parent.right
                anchors.rightMargin: 22
                anchors.verticalCenter: parent.verticalCenter
                width: height * 1.94
                height: Math.min(hero.height - 12, hero.width * 0.25)
                clip: true
                Image {
                    id: device
                    height: parent.height * 2.15
                    width: height * Launcher.brand.bannerAspect
                    x: -width * 0.272
                    y: -height * 0.278
                    source: "qrc:/assets/banner.webp"
                    fillMode: Image.Stretch
                    smooth: true
                }
                Rectangle {
                    anchors.fill: parent
                    gradient: Gradient {
                        orientation: Gradient.Horizontal
                        GradientStop { position: 0; color: hero.color }
                        GradientStop { position: 0.075; color: "transparent" }
                        GradientStop { position: 0.92; color: "transparent" }
                        GradientStop { position: 1; color: hero.color }
                    }
                }
                Rectangle {
                    anchors.fill: parent
                    gradient: Gradient {
                        GradientStop { position: 0; color: hero.color }
                        GradientStop { position: 0.08; color: "transparent" }
                        GradientStop { position: 0.88; color: "transparent" }
                        GradientStop { position: 1; color: hero.color }
                    }
                }
            }

            ColumnLayout {
                id: boot
                anchors.left: parent.left
                anchors.leftMargin: 28
                anchors.verticalCenter: parent.verticalCenter
                width: hero.width * 0.5 - 52
                spacing: 10
                Text {
                    text: Theme.modelName(Theme.currentModel())
                    color: Theme.text
                    font.pixelSize: 27
                    font.weight: Font.Bold
                }
                Text {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    font.pixelSize: Theme.bodySize
                    color: Theme.highlight
                    text: page.blocked || page.nextAction === "setup" ? Theme.tr(page.consoleAction.reason)
                        : page.game.id ? page.game.title : qsTr("System %1 · No game installed").arg(Launcher.system.version || "3.74")
                    textFormat: Text.PlainText
                    maximumLineCount: 2
                    elide: Text.ElideRight
                }
                Text {
                    visible: text.length > 0
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: Theme.accentBright
                    text: page.nextAction === "play" && page.game.id ? (Theme.currentModel() === "vte-1000"
                            ? qsTr("On the home screen, choose the game's icon with the controller or keyboard.") : qsTr("On the home screen, touch the game's icon."))
                        : page.nextAction === "prepare" ? qsTr("Prepare the native code once before starting.") : ""
                    font.pixelSize: Theme.bodySize - 1
                }
                AppButton {
                    objectName: "bootConsole"
                    Layout.topMargin: 10
                    iconName: page.nextAction ? Theme.actionIcon(page.nextAction) : page.blocked ? "wrench" : "play"
                    variant: "primary"
                    text: page.checking ? qsTr("Checking…") : page.nextAction === "prepare" ? qsTr("Prepare")
                        : page.nextAction === "setup" ? qsTr("Set up console") : page.blocked ? qsTr("Check setup") : qsTr("Start PS Vita")
                    available: !Launcher.jobRunning && !page.checking
                    reason: Theme.tr(page.consoleAction.reason)
                    onClicked: page.blocked ? page.navigate(6) : page.act(page.bootId)
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 6
            Text {
                Layout.fillWidth: true
                text: qsTr("My games")
                font.pixelSize: Theme.titleSize
                font.weight: Font.DemiBold
                color: Theme.text
            }
            AppButton {
                variant: "ghost"
                compact: true
                text: qsTr("View library")
                iconName: "library"
                onClicked: page.navigate(1)
            }
        }
        Text {
            visible: Launcher.gameCount === 0
            text: qsTr("Add a game package or a homebrew file to get started.")
            color: Theme.textMuted
            font.pixelSize: Theme.bodySize
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 10
            Repeater {
                model: Launcher.recentGames
                delegate: Rectangle {
                    id: game
                    required property int index
                    required property string entryId
                    required property string title
                    required property string cover
                    required property string status
                    readonly property var state: Launcher.revision >= 0 ? Launcher.actions(entryId) : ({})
                    readonly property string nextAction: Theme.nextAction(state)
                    readonly property bool selected: Launcher.selectedGame === entryId
                    visible: index < 5
                    Layout.fillWidth: true
                    implicitHeight: page.shortWindow ? 76 : 88
                    color: selected ? "#10243c" : details.hovered ? Theme.surfaceHover : Theme.surface
                    border.color: details.activeFocus || selected ? Theme.accentBright : Theme.border
                    radius: Theme.radius
                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 18
                        spacing: 18
                        ItemDelegate {
                            id: details
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            Accessible.name: game.title + ", " + qsTr("Details")
                            hoverEnabled: true
                            padding: 0
                            background: Item {}
                            onClicked: page.showGame(game.entryId)
                            contentItem: RowLayout {
                                spacing: 18
                                Rectangle {
                                    Layout.preferredWidth: 58
                                    Layout.preferredHeight: 58
                                    radius: 6
                                    clip: true
                                    color: "#162944"
                                    Icon { anchors.centerIn: parent; name: "gamepad"; color: Theme.accentBright; size: 28; visible: icon.status !== Image.Ready }
                                    Image {
                                        id: icon
                                        anchors.fill: parent
                                        source: game.cover
                                        fillMode: Image.PreserveAspectFit
                                        asynchronous: true
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    Text {
                                        Layout.fillWidth: true
                                        text: game.title
                                        textFormat: Text.PlainText
                                        color: Theme.text
                                        elide: Text.ElideRight
                                        font.pixelSize: Theme.subtitleSize
                                        font.weight: Font.DemiBold
                                    }
                                    Text {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        color: Theme.textMuted
                                        font.pixelSize: Theme.bodySize - 1
                                        text: Theme.statusLabel(game.status)
                                    }
                                }
                            }
                        }
                        AppButton {
                            objectName: "gameAction-" + game.entryId
                            text: Theme.actionLabel(game.nextAction)
                            iconName: Theme.actionIcon(game.nextAction)
                            available: !Launcher.jobRunning
                            onClicked: page.act(game.entryId)
                        }
                    }
                }
            }
        }
    }
}