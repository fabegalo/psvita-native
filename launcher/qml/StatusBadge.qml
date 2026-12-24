import QtQuick
import NativeLauncher

Badge {
    property string status: "pending"
    text: Theme.statusLabel(status)
    tone: Theme.statusColor(status)
    iconName: Theme.statusIcon(status)
}
