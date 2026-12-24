import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import NativeLauncher

Popup {
    id: dialog
    property string title: ""
    property string message: ""
    property string confirmText: qsTr("Confirm")
    property bool destructive: false
    signal confirmed()

    modal: true
    focus: true
    anchors.centerIn: Overlay.overlay
    width: Math.min(460, parent ? parent.width - 64 : 460)
    padding: 24
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
    Overlay.modal: Rectangle { color: Theme.alpha("#000000", 0.6) }
    background: Rectangle {
        radius: Theme.radiusLarge
        color: Theme.surfaceHigh
        border.color: Theme.borderStrong
    }
    contentItem: ColumnLayout {
        spacing: 14
        Text {
            Layout.fillWidth: true
            text: dialog.title
            color: Theme.text
            font.pixelSize: Theme.titleSize
            font.weight: Font.Bold
            wrapMode: Text.WordWrap
        }
        Text {
            Layout.fillWidth: true
            visible: text.length > 0
            text: dialog.message
            color: Theme.textMuted
            font.pixelSize: Theme.bodySize
            wrapMode: Text.WordWrap
            lineHeight: 1.2
        }
        RowLayout {
            Layout.topMargin: 8
            Layout.alignment: Qt.AlignRight
            spacing: 10
            AppButton {
                text: qsTr("Cancel")
                variant: "ghost"
                onClicked: dialog.close()
            }
            AppButton {
                text: dialog.confirmText
                variant: dialog.destructive ? "danger" : "primary"
                onClicked: { dialog.close(); dialog.confirmed() }
            }
        }
    }
}
