import QtQuick

Item {
    property real size: 38
    implicitWidth: size
    implicitHeight: size

    Image {
        anchors.fill: parent
        fillMode: Image.PreserveAspectFit
        source: "qrc:/assets/app-icon.svg"
        sourceSize: Qt.size(256, 256)
        mipmap: true
    }
}
