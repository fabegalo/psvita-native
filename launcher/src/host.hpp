#pragma once
// Child processes and the Python interpreter that runs the project's CLI. Compilers and the
// native runtime are reported and installed by scripts/session.py itself.
#include <QProcess>
#include <QString>
#include <QStringList>

#include <atomic>
#include <functional>

namespace nl {
struct Python {
    bool checked{};
    QStringList command; // program followed by leading arguments, e.g. {"py", "-3"}
    QString version;

    [[nodiscard]] bool ready() const { return !command.isEmpty(); }
};

// Child processes of this GUI application get no console window of their own (Windows); on other
// hosts they start a new process group so a stop reaches the whole tree.
void configure_child(QProcess& process);

// Both block: run them on a worker thread. `root` is the project folder, whose own Python comes after the computer's.
Python find_python(const QString& chosen, const QString& root);
// Installs the Python pinned in scripts/toolchain.json under .local/tools; returns why not, or an empty text.
QString install_python(const QString& root, const std::atomic_bool& cancelled, const std::function<void(double)>& progress);
} // namespace nl
