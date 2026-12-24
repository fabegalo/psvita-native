#include "host.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QSysInfo>
#include <QTemporaryDir>
#include <QTimer>

#ifdef Q_OS_WIN
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace nl {
namespace {
// The entry of toolchain.json for this computer, with the folder it is installed in.
struct Package {
    QString url, folder, program;
    QByteArray sha256;
    qint64 size{};
};

Package python_package(const QString& root) {
#if defined(Q_OS_WIN)
    const QString system = QStringLiteral("windows"), program = QStringLiteral("python/python.exe");
#elif defined(Q_OS_MACOS)
    const QString system = QStringLiteral("macos"), program = QStringLiteral("python/bin/python3");
#else
    const QString system = QStringLiteral("linux"), program = QStringLiteral("python/bin/python3");
#endif
    QFile file(QDir(root).filePath(QStringLiteral("scripts/toolchain.json")));
    if (!file.open(QIODevice::ReadOnly)) return {};
    const auto python = QJsonDocument::fromJson(file.readAll()).object().value(QStringLiteral("python")).toObject();
    const QString cpu = QSysInfo::currentCpuArchitecture();
    const QString host = system + (cpu == QLatin1String("x86_64") ? QStringLiteral("-x64") : QLatin1Char('-') + cpu);
    const auto entry = python.value(host).toObject();
    if (entry.isEmpty()) return {};
    const QString folder = QDir(root).filePath(QStringLiteral(".local/tools/python-%1-%2").arg(python.value(QStringLiteral("version")).toString(), host));
    return {entry.value(QStringLiteral("url")).toString(), folder, QDir(folder).filePath(program),
            entry.value(QStringLiteral("sha256")).toString().toLatin1(), entry.value(QStringLiteral("size")).toInteger()};
}
} // namespace

void configure_child(QProcess& process) {
#ifdef Q_OS_WIN
    process.setCreateProcessArgumentsModifier(
        [](QProcess::CreateProcessArguments* args) { args->flags |= CREATE_NO_WINDOW; });
#else
    process.setChildProcessModifier([] { ::setpgid(0, 0); });
#endif
}

Python find_python(const QString& chosen, const QString& root) {
    Python result;
    result.checked = true;
    QList<QStringList> candidates;
    if (!chosen.isEmpty()) candidates = {{chosen}};
#ifdef Q_OS_WIN
    else candidates = {{QStringLiteral("py"), QStringLiteral("-3")}, {QStringLiteral("python")}, {QStringLiteral("python3")}};
#else
    // An app opened from Finder does not get the shell's PATH, where Homebrew installs Python.
    else candidates = {{QStringLiteral("python3")}, {QStringLiteral("python")}, {QStringLiteral("/opt/homebrew/bin/python3")},
                       {QStringLiteral("/usr/local/bin/python3")}};
#endif
    if (const auto own = python_package(root); chosen.isEmpty() && QFileInfo(own.program).isFile()) candidates << QStringList{own.program};
    // Running it also rejects the Windows Store alias, which exists on PATH but is not Python.
    const QString check = QStringLiteral("import sys; print('%d.%d.%d' % sys.version_info[:3]); sys.exit(sys.version_info < (3, 11))");
    for (const auto& candidate : candidates) {
        QProcess process;
        configure_child(process);
        process.start(candidate.first(), candidate.mid(1) + QStringList{QStringLiteral("-c"), check});
        if (!process.waitForStarted(5000)) continue;
        if (!process.waitForFinished(15000)) {
            process.kill();
            process.waitForFinished(2000);
            continue;
        }
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) continue;
        result.command = candidate;
        result.version = QString::fromLatin1(process.readAllStandardOutput()).trimmed();
        break;
    }
    return result;
}

QString install_python(const QString& root, const std::atomic_bool& cancelled, const std::function<void(double)>& progress) {
    const auto package = python_package(root);
    if (package.url.isEmpty()) return QStringLiteral("There is no Python for this computer");
    const QString failed = QStringLiteral("Python could not be downloaded"), tools = QFileInfo(package.folder).path();
    QDir().mkpath(tools);
    QTemporaryDir scratch(tools + QStringLiteral("/.new-XXXXXX"));
    if (!scratch.isValid()) return QStringLiteral("The project folder is not writable");
    QFile archive(scratch.filePath(QStringLiteral("python.tar.gz")));
    if (!archive.open(QIODevice::WriteOnly)) return QStringLiteral("The project folder is not writable");
    QNetworkAccessManager network;
    QNetworkRequest request{QUrl(package.url)};
    request.setTransferTimeout(60000);
    auto* reply = network.get(request); // redirects never leave https
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 received = 0;
    QEventLoop loop;
    QTimer watch;
    QObject::connect(&watch, &QTimer::timeout, reply, [&] { if (cancelled) reply->abort(); });
    watch.start(100);
    const auto take = [&] {
        const QByteArray block = reply->readAll();
        received += block.size();
        hash.addData(block);
        if (received > package.size || archive.write(block) != block.size()) reply->abort();
        else progress(double(received) / double(package.size));
    };
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, take);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    if (!reply->isFinished()) loop.exec();
    if (reply->error() != QNetworkReply::NoError) return failed + QStringLiteral(": ") + reply->errorString();
    take();
    archive.close();
    if (received != package.size || hash.result().toHex() != package.sha256) return failed;
#ifdef Q_OS_WIN
    const QString tar = qEnvironmentVariable("SystemRoot") + QStringLiteral("/System32/tar.exe");
#else
    const QString tar = QStringLiteral("tar");
#endif
    QDir(scratch.path()).mkdir(QStringLiteral("unpacked"));
    QProcess process;
    configure_child(process);
    process.start(tar, {QStringLiteral("-xzf"), archive.fileName(), QStringLiteral("-C"), scratch.filePath(QStringLiteral("unpacked"))});
    if (!process.waitForFinished(300000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return QStringLiteral("Python could not be unpacked");
    // It appears whole or not at all.
    if (!QDir().rename(scratch.filePath(QStringLiteral("unpacked")), package.folder) && !QFileInfo(package.program).isFile())
        return QStringLiteral("Python could not be unpacked");
    return {};
}
} // namespace nl
