import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts
import NativeLauncher
import NativeLauncher.Backend

ApplicationWindow {
    id: window
    width: initialWindowSize.width
    height: initialWindowSize.height
    minimumWidth: 980
    minimumHeight: 640
    visible: true
    title: Launcher.brand.name
    color: Theme.bg
    font.family: Qt.platform.os === "windows" ? "Segoe UI" : Qt.application.font.family
    font.pixelSize: Theme.bodySize

    property int currentPage: 0
    readonly property var pageNames: ["home", "library", "console", "saves", "controls", "video", "diagnostics", "settings", "about"]
    readonly property string currentPageName: pageNames[currentPage]
    property bool closeConfirmed: false

    function navigate(index) { currentPage = index }
    function showGame(id) {
        if (id === "vita:") { navigate(2); return }
        navigate(1)
        libraryPage.select(id.startsWith("vita:") ? id.slice(5) : id)
    }
    // The one place that starts what an entry offers next (Theme.nextAction).
    function act(id) {
        const actions = Launcher.actions(id)
        switch (Theme.nextAction(actions)) {
        case "play": Launcher.play(id); return
        case "prepare": Launcher.prepare(id); return
        case "setup": navigate(2); return
        case "install":
            if (!actions.needsLicense) { Launcher.install(id); return }
            licenseDialog.entryId = id
            licenseDialog.open()
            return
        }
        showGame(id)
    }

    // Automation hook (tests and screenshots).
    function automationShow(name) {
        toasts.clear()
        switch (name) {
        case "home": currentPage = 0; return true
        case "library": Launcher.libraryView = "grid"; libraryPage.selectedId = ""; currentPage = 1; return true
        case "library-detail": {
            currentPage = 1
            const id = Launcher.games.idAt(0)
            libraryPage.selectedId = id
            return id.length > 0
        }
        case "library-list": Launcher.libraryView = "list"; currentPage = 1; return true
        case "console": Launcher.libraryView = "grid"; currentPage = 2; return true
        case "job":
            jobDock.expanded = true
            if (Launcher.jobEntryId.length > 0) showGame(Launcher.jobEntryId)
            return true
        }
        const index = pageNames.indexOf(name)
        if (index >= 0) currentPage = index
        return index >= 0
    }

    FileDialog {
        id: fileDialog
        title: qsTr("Add files")
        fileMode: FileDialog.OpenFiles
        nameFilters: Launcher.fileFilters.map(f => Theme.tr(f))
        onAccepted: Launcher.importUrls(selectedFiles)
    }
    FolderDialog {
        id: folderDialog
        title: qsTr("Add a folder to the library")
        onAccepted: Launcher.addFolder(selectedFolder)
    }
    FileDialog {
        id: licenseDialog
        property string entryId: ""
        title: qsTr("Choose the license (work.bin) of this package")
        nameFilters: [Theme.tr("Licenses (*.bin *.rif)"), Theme.tr("All files (*)")]
        onAccepted: Launcher.install(entryId, selectedFile)
    }
    ConfirmDialog {
        id: quitDialog
        title: Launcher.jobMode === "play" ? qsTr("Close the running session?")
             : Launcher.jobMode === "install" ? qsTr("Cancel the installation?")
             : Launcher.jobMode === "setup" ? qsTr("Cancel the setup?") : qsTr("Cancel the preparation?")
        message: Launcher.jobMode === "play" ? qsTr("The console window is asked to close, so its save data is written.")
                                             : qsTr("What is already done is reused the next time.")
        confirmText: qsTr("Quit")
        destructive: true
        onConfirmed: { Launcher.stopJob(); window.closeConfirmed = true; window.close() }
    }
    onClosing: close => {
        if (Launcher.jobRunning && !closeConfirmed) {
            close.accepted = false
            quitDialog.open()
        }
    }

    // Backdrop: soft console-coloured light behind the content.
    Canvas {
        anchors.fill: parent
        renderStrategy: Canvas.Cooperative
        onWidthChanged: requestPaint()
        onHeightChanged: requestPaint()
        onPaint: {
            const ctx = getContext("2d")
            ctx.reset()
            const a = Theme.backdropA, b = Theme.backdropB
            let g = ctx.createRadialGradient(width * 0.85, -height * 0.05, 0, width * 0.85, -height * 0.05, Math.max(width, height) * 0.75)
            g.addColorStop(0, Qt.rgba(a.r, a.g, a.b, 0.17))
            g.addColorStop(0.5, Qt.rgba(a.r, a.g, a.b, 0.05))
            g.addColorStop(1, Qt.rgba(0, 0, 0, 0))
            ctx.fillStyle = g
            ctx.fillRect(0, 0, width, height)
            g = ctx.createRadialGradient(width * 0.25, height * 1.1, 0, width * 0.25, height * 1.1, Math.max(width, height) * 0.6)
            g.addColorStop(0, Qt.rgba(b.r, b.g, b.b, 0.07))
            g.addColorStop(1, Qt.rgba(0, 0, 0, 0))
            ctx.fillStyle = g
            ctx.fillRect(0, 0, width, height)
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        Sidebar {
            Layout.fillHeight: true
            currentIndex: window.currentPage
            collapsed: window.width < 1140
            onNavigate: index => window.navigate(index)
        }

        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            StackLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                currentIndex: window.currentPage

                HomePage {
                    id: homePage
                    onNavigate: index => window.navigate(index)
                    onShowGame: id => window.showGame(id)
                    onRequestImport: fileDialog.open()
                    onAct: id => window.act(id)
                }
                LibraryPage {
                    id: libraryPage
                    onAct: id => window.act(id)
                    onRequestImport: fileDialog.open()
                    onRequestFolder: folderDialog.open()
                }
                ConsolePage { onNavigate: index => window.navigate(index) }
                SavesPage {}
                ControlsPage {}
                VideoPage {}
                DiagnosticsPage {}
                SettingsPage {
                    onRequestFolder: folderDialog.open()
                }
                AboutPage {}
            }
            JobDock {
                id: jobDock
                Layout.fillWidth: true
                Layout.preferredHeight: implicitHeight
                onShowEntry: id => window.showGame(id)
            }
        }
    }

    Toasts {
        id: toasts
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: 24
        anchors.bottomMargin: 24 + jobDock.height
        z: 10
    }

    DropOverlay {
        anchors.fill: parent
        active: drop.containsDrag
        z: 20
    }
    DropArea {
        id: drop
        anchors.fill: parent
        keys: ["text/uri-list"]
        onDropped: event => {
            if (event.hasUrls) {
                Launcher.importUrls(event.urls)
                event.acceptProposedAction()
            }
        }
    }

    Shortcut { sequence: "Ctrl+1"; onActivated: window.navigate(0) }
    Shortcut { sequence: "Ctrl+2"; onActivated: window.navigate(1) }
    Shortcut { sequence: "Ctrl+3"; onActivated: window.navigate(2) }
    Shortcut { sequence: "Ctrl+4"; onActivated: window.navigate(3) }
    Shortcut { sequence: "Ctrl+,"; onActivated: window.navigate(7) }
    Shortcut { sequences: [StandardKey.Open]; onActivated: fileDialog.open() }
    Shortcut { sequence: "F5"; onActivated: Launcher.rescan() }
}
