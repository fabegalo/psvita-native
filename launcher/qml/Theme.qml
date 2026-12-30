pragma Singleton
import QtQuick
import NativeLauncher.Backend

// Design tokens: navy-black surfaces with the project banner's electric blue as the accent and
// cool silver highlights; colour is otherwise used sparingly.
QtObject {
    readonly property color bg: "#05070d"
    readonly property color bgRaised: "#0a0d16"
    readonly property color sidebar: "#070a12"
    readonly property color surface: "#0f131d"
    readonly property color surfaceHigh: "#161b27"
    readonly property color surfaceHover: "#1f2533"
    readonly property color surfaceSunken: "#0b0f17"
    readonly property color border: "#212838"
    readonly property color borderStrong: "#36405a"
    readonly property color accent: "#1a8cff"
    readonly property color accentMid: "#3d9fff"
    readonly property color accentBright: "#6cb8ff"
    readonly property color accentAlt: "#4fd2ff"
    readonly property color accentDeep: "#0b4f9e"
    readonly property color highlight: "#c9d6ea"
    readonly property color text: "#f4f4f7"
    readonly property color textMuted: "#a9a9b8"
    readonly property color textFaint: "#6c6c7c"
    readonly property color success: "#3fcf8e"
    readonly property color warning: "#f5a524"
    readonly property color danger: "#ff5f6d"
    readonly property color info: "#7fb2ff"
    // Face button colours (decoration only): triangle, circle, cross, square.
    readonly property var deco: ["#3fcf8e", "#ff5f6d", "#7fb2ff", "#e48bd6"]
    readonly property color backdropA: "#1a8cff"
    readonly property color backdropB: "#4a3cff"

    readonly property real coverAspect: 1.29  // PS Vita game case height / width
    readonly property int radiusSmall: 6
    readonly property int radius: 10
    readonly property int radiusLarge: 16
    readonly property int gap: 16
    readonly property int pagePadding: 32

    readonly property int captionSize: 12
    readonly property int bodySize: 14
    readonly property int subtitleSize: 16
    readonly property int titleSize: 20
    readonly property int headlineSize: 28

    readonly property bool reduceMotion: Launcher.reduceMotion
    readonly property int fast: reduceMotion ? 0 : 130
    readonly property int normal: reduceMotion ? 0 : 220

    function alpha(c: color, a: real): color { return Qt.rgba(c.r, c.g, c.b, a) }
    function hex(c) { return c.toString().slice(1, 7) }
    // Texts produced by the backend and the importer are English; the catalog translates them.
    function tr(text) { return text ? qsTranslate("Backend", text) : "" }

    function modelName(model) { return model === "vte-1000" ? "PlayStation TV" : model === "pch-2000" ? "PCH-2000 Slim" : "PCH-1000" }
    // The hardware model of the console in use.
    function currentModel() {
        const found = (Launcher.system.consoles || []).find(console => console.id === Launcher.system.console)
        return found ? found.model : ""
    }

    // What a library entry offers next, from Launcher.actions(id).
    function nextAction(actions) {
        return !actions ? "" : actions.canPlay ? "play" : actions.canInstall ? "install" : actions.canPrepare ? "prepare"
             : actions.needsSetup ? "setup" : ""
    }
    function actionLabel(action) {
        switch (action) {
        case "play": return qsTr("Play")
        case "install": return qsTr("Install")
        case "prepare": return qsTr("Prepare")
        case "setup": return qsTr("Set up console")
        }
        return qsTr("Details")
    }
    function actionIcon(action) {
        switch (action) {
        case "play": return "play"
        case "install": return "download"
        case "prepare": return "bolt"
        case "setup": return "wrench"
        }
        return "info"
    }
    function statusLabel(status) {
        switch (status) {
        case "pending": return qsTr("Identifying…")
        case "package": return qsTr("Not installed")
        case "unprepared": return qsTr("Not prepared")
        case "ready": return qsTr("Ready")
        case "unsupported": return qsTr("Not supported yet")
        case "invalid": return qsTr("Not recognized")
        case "missing": return qsTr("File missing")
        }
        return status
    }
    function statusColor(status) {
        switch (status) {
        case "package":
        case "unprepared": return info
        case "ready": return success
        case "unsupported": return warning
        case "invalid":
        case "missing": return danger
        }
        return textMuted
    }
    function statusIcon(status) {
        switch (status) {
        case "pending": return "clock"
        case "package": return "download"
        case "unprepared": return "bolt"
        case "ready": return "check-circle"
        case "unsupported": return "layers"
        case "invalid": return "alert"
        case "missing": return "x-circle"
        }
        return "info"
    }
    function reasonText(code, arg) {
        switch (code) {
        case "encrypted-executable": return qsTr("Its executable %1 could not be decrypted on this computer.").arg(arg)
        case "package-kind": return qsTr("Only game packages can be installed so far, not updates or additional content.")
        case "not-installed": return qsTr("Install the game from its package; folders outside the installed games are not used.")
        }
        return ""
    }
    function statusDescription(entry) {
        if (!entry || !entry.status) return ""
        switch (entry.status) {
        case "pending": return qsTr("The project's importer is reading the file header.")
        case "package": return entry.reasonCode === "needs-license"
                               ? qsTr("Install the package first. Its license (work.bin) was not found beside it, so you will be asked for it.")
                               : qsTr("The package and its license were found. Install it to play.")
        case "unprepared": return qsTr("Installed. Prepare translates the game to native code once; it can take a long time.")
        case "ready": return entry.system === "homebrew" ? qsTr("Prepared when it starts, in a few seconds.")
                                                          : qsTr("Play starts the PS Vita. Touch the game's icon on its home screen.")
        case "unsupported": return reasonText(entry.reasonCode, entry.reasonArg)
        case "invalid": return tr(entry.error) || qsTr("The importer did not accept this file.")
        case "missing": return qsTr("The registered file is not accessible. Reconnect its drive or remove the entry.")
        }
        return ""
    }
    function resultLabel(result) {
        switch (result) {
        case "ok": return qsTr("Last run finished normally")
        case "failed": return qsTr("Last run failed")
        case "stopped": return qsTr("Last run was stopped")
        }
        return ""
    }
    function regionName(region) {
        switch (region) {
        case "NTSC-U": return qsTr("North America")
        case "NTSC-J": return qsTr("Japan")
        case "PAL": return qsTr("Europe / PAL")
        case "NTSC-KR": return qsTr("South Korea")
        case "NTSC-BR": return qsTr("Brazil")
        case "NTSC-ROC": return qsTr("Taiwan")
        case "ASIA": return qsTr("Asia")
        }
        return region
    }
    function regionShort(region) {
        switch (region) {
        case "NTSC-U": return "USA"
        case "NTSC-J": return "JPN"
        case "PAL": return "PAL"
        case "NTSC-KR": return "KOR"
        case "NTSC-BR": return "BRA"
        }
        return region
    }
    function systemName(system) {
        switch (system) {
        case "vita": return "PS Vita"
        case "homebrew": return qsTr("Homebrew")
        }
        return system
    }
}
