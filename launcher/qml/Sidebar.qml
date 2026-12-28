import QtQuick
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Rectangle {
    id: sidebar
    property int currentIndex: 0
    property bool collapsed: false
    signal navigate(int index)

    readonly property var pages: [
        { label: qsTr("Home"), icon: "home" },
        { label: qsTr("Library"), icon: "library" },
        { label: qsTr("Console"), icon: "chip" },
        { label: qsTr("Saves"), icon: "memory" },
        { label: qsTr("Controls"), icon: "gamepad" },
        { label: qsTr("Video"), icon: "monitor" },
        { label: qsTr("Diagnostics"), icon: "wrench" },
        { label: qsTr("Settings"), icon: "settings" },
        { label: qsTr("About"), icon: "info" }
    ]
    readonly property bool showSettings: currentIndex >= 4

    implicitWidth: collapsed ? 72 : 218
    color: Theme.sidebar
    Behavior on implicitWidth { NumberAnimation { duration: Theme.normal; easing.type: Easing.OutCubic } }

    Rectangle {
        anchors.right: parent.right
        width: 1
        height: parent.height
        gradient: Gradient {
            GradientStop { position: 0; color: Theme.alpha(Theme.accent, 0.4) }
            GradientStop { position: 0.45; color: Theme.border }
            GradientStop { position: 1; color: Theme.border }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: sidebar.collapsed ? 12 : 16
        anchors.topMargin: 22
        spacing: 6

        RowLayout {
            Layout.fillWidth: true
            Layout.bottomMargin: 18
            Layout.leftMargin: sidebar.collapsed ? 0 : 4
            spacing: 12
            BrandMark {
                size: 38
                Layout.alignment: sidebar.collapsed ? Qt.AlignHCenter : Qt.AlignLeft
                Layout.fillWidth: sidebar.collapsed
            }
            Column {
                visible: !sidebar.collapsed
                Layout.fillWidth: true
                spacing: 1
                Text {
                    text: Launcher.brand.name
                    width: parent.width
                    fontSizeMode: Text.HorizontalFit
                    minimumPixelSize: 11
                    elide: Text.ElideRight
                    color: Theme.text
                    font.pixelSize: 18
                    font.weight: Font.Bold
                }
                Text {
                    text: "v" + Launcher.version
                    color: Theme.textFaint
                    font.pixelSize: Theme.captionSize
                }
            }
        }

        component Link: NavItem {
            required property int page
            Layout.fillWidth: true
            Layout.preferredHeight: 40
            label: sidebar.pages[page].label
            iconName: sidebar.pages[page].icon
            collapsed: sidebar.collapsed
            active: sidebar.currentIndex === page
            badge: page === 1 && Launcher.gameCount ? String(Launcher.gameCount)
                 : page === 6 && !Launcher.checking && Launcher.problem.length > 0 ? "!" : ""
            onClicked: sidebar.navigate(page)
        }
        Link { page: 0 }
        Link { page: 1 }
        Link { page: 2 }
        Link { page: 3 }
        Rectangle {
            Layout.fillWidth: true
            Layout.topMargin: 8
            Layout.bottomMargin: 8
            implicitHeight: 1
            color: Theme.border
        }
        Link { page: 7 }
        Repeater {
            model: sidebar.showSettings ? [4, 5, 6, 8] : []
            delegate: Link {
                required property int modelData
                page: modelData
                Layout.leftMargin: sidebar.collapsed ? 0 : 10
                Layout.preferredHeight: 36
            }
        }

        Item { Layout.fillHeight: true }

        // Background work
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 40
            visible: Launcher.pendingTasks > 0
            radius: Theme.radius
            color: Theme.alpha(Theme.accent, 0.08)
            border.color: Theme.alpha(Theme.accent, 0.25)
            Row {
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: sidebar.collapsed ? (parent.width - 16) / 2 : 12
                spacing: 10
                Spinner { size: 16; anchors.verticalCenter: parent.verticalCenter }
                Text {
                    visible: !sidebar.collapsed
                    width: sidebar.width - 80
                    text: Launcher.scanCount > 0 ? qsTr("Scanning folders…")
                        : Launcher.probeCount > 0 ? qsTr("Identifying %1 file(s)…").arg(Launcher.probeCount)
                        : qsTr("Checking tools…")
                    color: Theme.textMuted
                    elide: Text.ElideRight
                    font.pixelSize: Theme.captionSize
                    anchors.verticalCenter: parent.verticalCenter
                }
            }
        }

    }
}
