import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

Item {
    id: page
    property string selectedId: ""
    signal requestImport()
    signal requestFolder()
    signal act(string id)

    function select(id) { selectedId = id }
    readonly property var model: Launcher.games
    readonly property bool listView: Launcher.libraryView === "list"
    readonly property bool narrow: width < 1240

    Connections {
        target: Launcher
        function onEntryRemoved(id) { if (page.selectedId === id) page.selectedId = "" }
    }
    Binding { target: Launcher.games; property: "sortMode"; value: Launcher.librarySort }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.pagePadding
        anchors.topMargin: Theme.pagePadding
        anchors.bottomMargin: 0
        spacing: 18

        PageHeader {
            Layout.fillWidth: true
            Layout.minimumHeight: 40
            title: qsTr("Library")
            AppButton { text: qsTr("Rescan"); iconName: "refresh"; variant: "ghost"; compact: page.narrow; onClicked: Launcher.rescan() }
            AppButton { text: qsTr("Add folder"); iconName: "folder"; compact: page.narrow; onClicked: page.requestFolder() }
            AppButton { text: qsTr("Add files"); iconName: "plus"; variant: "primary"; compact: page.narrow; onClicked: page.requestImport() }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 12
            SearchField {
                id: search
                Layout.fillWidth: true
                Layout.maximumWidth: 420
                placeholderText: qsTr("Search by title or product code")
                onTextChanged: Launcher.games.search = text
            }
            ChipGroup {
                current: Launcher.games.filter
                model: [
                    { key: "all", label: qsTr("All"), count: Launcher.gameCount },
                    { key: "ready", label: qsTr("Ready to play"), count: Launcher.readyCount },
                    { key: "favorites", label: qsTr("Favorites"), count: Launcher.favoriteCount },
                    { key: "attention", label: qsTr("Attention"), count: Launcher.attentionCount }
                ]
                onPicked: key => Launcher.games.filter = key
            }
            Item { Layout.fillWidth: true }
            AppComboBox {
                implicitWidth: 170
                textRole: "label"
                valueRole: "key"
                model: [
                    { key: "title", label: qsTr("Sort: title") },
                    { key: "recent", label: qsTr("Sort: recent") },
                    { key: "added", label: qsTr("Sort: date added") }
                ]
                currentIndex: Math.max(0, ["title", "recent", "added"].indexOf(Launcher.librarySort))
                onActivated: Launcher.librarySort = currentValue
            }
            Rectangle {
                implicitWidth: viewRow.implicitWidth + 8
                implicitHeight: 40
                radius: Theme.radius
                color: Theme.surface
                border.color: Theme.border
                Row {
                    id: viewRow
                    anchors.centerIn: parent
                    spacing: 2
                    IconButton { iconName: "grid"; size: 32; tooltip: qsTr("Grid"); checked: !page.listView; onClicked: Launcher.libraryView = "grid" }
                    IconButton { iconName: "list"; size: 32; tooltip: qsTr("List"); checked: page.listView; onClicked: Launcher.libraryView = "list" }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 20

            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true

                EmptyState {
                    anchors.centerIn: parent
                    width: parent.width
                    visible: page.model.count === 0
                    iconName: Launcher.gameCount === 0 ? "disc" : "search"
                    title: Launcher.gameCount === 0 ? qsTr("No games yet") : qsTr("Nothing matches")
                    message: Launcher.gameCount === 0
                             ? Theme.tr(Launcher.brand.emptyHint)
                             : qsTr("Try another search or filter.")
                    AppButton { visible: Launcher.gameCount === 0; text: qsTr("Add files"); iconName: "plus"; variant: "primary"; onClicked: page.requestImport() }
                    AppButton { visible: Launcher.gameCount === 0; text: qsTr("Add folder"); iconName: "folder"; onClicked: page.requestFolder() }
                    AppButton {
                        visible: Launcher.gameCount > 0
                        text: qsTr("Clear filters")
                        onClicked: { search.clear(); Launcher.games.filter = "all" }
                    }
                }

                GridView {
                    id: grid
                    anchors.fill: parent
                    // Cards sit 11 px inside their cells for the hover lift and glow ring; the view
                    // reaches into the page padding by that much, so covers line up with the header,
                    // the search field and the list rows.
                    anchors.topMargin: -10
                    anchors.leftMargin: -11
                    visible: !page.listView && page.model.count > 0
                    clip: true
                    model: page.model
                    readonly property int columns: Math.max(2, Math.floor(width / 196))
                    cellWidth: Math.floor(width / columns)
                    cellHeight: (cellWidth - 22) * Theme.coverAspect + 96
                    topMargin: 10
                    bottomMargin: 24
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: AppScrollBar {}
                    delegate: Item {
                        id: cell
                        required property string entryId
                        required property string title
                        required property string region
                        required property string cover
                        required property string status
                        required property bool favorite
                        required property var badges
                        width: grid.cellWidth
                        height: grid.cellHeight
                        GameCard {
                            x: 11
                            y: 0
                            width: parent.width - 22
                            entryId: cell.entryId
                            title: cell.title
                            region: cell.region
                            cover: cell.cover
                            status: cell.status
                            favorite: cell.favorite
                            caption: cell.badges.length > 0 ? cell.badges[0] : ""
                            selected: page.selectedId === cell.entryId
                            running: Launcher.jobRunning && Launcher.jobEntryId === actionState.target
                            onActivated: page.selectedId = page.selectedId === cell.entryId ? "" : cell.entryId
                            onOpened: page.act(cell.entryId)
                            onActRequested: page.act(cell.entryId)
                        }
                    }
                }

                ListView {
                    anchors.fill: parent
                    visible: page.listView && page.model.count > 0
                    clip: true
                    spacing: 8
                    bottomMargin: 24
                    model: page.model
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: AppScrollBar {}
                    delegate: GameRow {
                        required entryId
                        required title
                        required headerTitle
                        required region
                        required cover
                        required status
                        required badges
                        required favorite
                        required lastPlayed
                        width: ListView.view.width - 12
                        selected: page.selectedId === entryId
                        running: Launcher.jobRunning && Launcher.jobEntryId === actionState.target
                        onActivated: page.selectedId = page.selectedId === entryId ? "" : entryId
                        onOpened: page.act(entryId)
                        onActRequested: page.act(entryId)
                    }
                }
            }

            GameDetails {
                Layout.preferredWidth: page.narrow ? 360 : 400
                Layout.fillHeight: true
                Layout.bottomMargin: 20
                visible: page.selectedId.length > 0
                entryId: page.selectedId
                onAct: page.act(entryId)
                onCloseRequested: page.selectedId = ""
            }
        }
    }
}
