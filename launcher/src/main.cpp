// psvita-native desktop launcher: a library of the user's installed games, packages and homebrew,
// with Install, Prepare and Play driving scripts/session.py (offline AOT, then a native session in
// its own window). It does not emulate, decode or imitate LiveArea or any console interface.
#include "automation.hpp"
#include "icon_provider.hpp"
#include "launcher.hpp"
#include "translation.hpp"

#include <QCommandLineParser>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QStyleHints>
#include <QUrl>

namespace {
// The project checkout: the directory holding scripts/session.py, searched upwards
// from the executable (build trees live inside the checkout), else the source tree.
QString project_root(const QString& override) {
    const auto is_root = [](const QDir& dir) { return QFileInfo::exists(dir.filePath(QStringLiteral("scripts/session.py"))); };
    if (!override.isEmpty()) return QDir(override).absolutePath();
    QDir dir(QCoreApplication::applicationDirPath());
    for (int depth = 0; depth < 8; ++depth) {
        if (is_root(dir)) return dir.absolutePath();
        if (!dir.cdUp()) break;
    }
    return QDir(QStringLiteral(LAUNCHER_PROJECT_ROOT)).absolutePath();
}
} // namespace

int main(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i)
        if (QByteArray(argv[i]) == "--automate") nl::install_automation_message_handler();
    QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);
    QGuiApplication app(argc, argv);
    QGuiApplication::setApplicationName(QStringLiteral("psvita-native"));
    QGuiApplication::setOrganizationName(QStringLiteral("psvita-native"));
    QGuiApplication::setApplicationDisplayName(QStringLiteral("psvita-native"));
    QGuiApplication::setApplicationVersion(QStringLiteral(LAUNCHER_VERSION));
    QGuiApplication::setWindowIcon(QIcon(QStringLiteral(":/assets/app-icon.svg")));
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    QGuiApplication::styleHints()->setColorScheme(Qt::ColorScheme::Dark);
#endif
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("psvita-native desktop launcher"));
    parser.addHelpOption();
    parser.addVersionOption();
    const QCommandLineOption root_option({QStringLiteral("root")}, QStringLiteral("Project checkout (default: found from the executable)."), QStringLiteral("dir"));
    const QCommandLineOption data_dir({QStringLiteral("data-dir")}, QStringLiteral("Library and settings directory (default: .local/launcher)."), QStringLiteral("dir"));
    const QCommandLineOption python({QStringLiteral("python")}, QStringLiteral("Python interpreter for the project's CLI."), QStringLiteral("path"));
    const QCommandLineOption automate({QStringLiteral("automate")}, QStringLiteral("Scripted run: import, visit every page, verify persistence, exit."));
    const QCommandLineOption import_option({QStringLiteral("import")}, QStringLiteral("File or folder to import (automation)."), QStringLiteral("path"));
    const QCommandLineOption screenshots({QStringLiteral("screenshots")}, QStringLiteral("Capture every page to PNG files (automation)."), QStringLiteral("dir"));
    const QCommandLineOption expect_entries({QStringLiteral("expect-entries")}, QStringLiteral("Persisted entries expected (automation)."), QStringLiteral("n"));
    const QCommandLineOption expect_ready({QStringLiteral("expect-ready")}, QStringLiteral("Ready entries expected (automation)."), QStringLiteral("n"));
    const QCommandLineOption job({QStringLiteral("job")}, QStringLiteral("prepare:<id>, play:<id> or setup:<file>|<file> after the UI checks; the id is a product code or an entry id (automation)."), QStringLiteral("mode:id"));
    const QCommandLineOption seconds({QStringLiteral("job-seconds")}, QStringLiteral("Close a play job after this many seconds (automation)."), QStringLiteral("n"));
    const QCommandLineOption window_size({QStringLiteral("window-size")}, QStringLiteral("Initial window size WxH."), QStringLiteral("size"));
    parser.addOptions({root_option, data_dir, python, automate, import_option, screenshots, expect_entries, expect_ready, job, seconds, window_size});
    parser.process(app);

    const QString root = project_root(parser.value(root_option));
    QString data = parser.value(data_dir);
    if (data.isEmpty()) data = QDir(root).filePath(QStringLiteral(".local/launcher"));
    nl::Launcher launcher(root, QDir(data).absolutePath(), parser.value(python));
    launcher.setAutomated(parser.isSet(automate));
    qmlRegisterSingletonInstance("NativeLauncher.Backend", 1, 0, "Launcher", &launcher);
    qmlRegisterUncreatableType<nl::EntryFilterModel>("NativeLauncher.Backend", 1, 0, "EntryFilterModel", QStringLiteral("backend"));
    qmlRegisterUncreatableType<nl::LogModel>("NativeLauncher.Backend", 1, 0, "LogModel", QStringLiteral("backend"));

    QQmlApplicationEngine engine;
    nl::Translation translation;
    QString applied;
    const auto translate = [&] {
        const QString language = launcher.language();
        if (language == applied) return;
        applied = language;
        translation.setPortuguese(language == QLatin1String("pt-BR") ||
                                  (language == QLatin1String("auto") && QLocale::system().language() == QLocale::Portuguese));
        engine.retranslate();
    };
    app.installTranslator(&translation);
    QObject::connect(&launcher, &nl::Launcher::settingsChanged, &engine, translate);
    translate();
    engine.addImageProvider(QStringLiteral("icon"), new nl::IconProvider);
    QSize initial(1360, 860);
    if (parser.isSet(window_size)) {
        const auto parts = parser.value(window_size).split(QLatin1Char('x'));
        if (parts.size() == 2) initial = QSize(parts[0].toInt(), parts[1].toInt());
    }
    engine.rootContext()->setContextProperty(QStringLiteral("initialWindowSize"), initial);
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app, [] { QCoreApplication::exit(1); },
                     Qt::QueuedConnection);
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/NativeLauncher/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) return 1;
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &launcher, [&launcher] { launcher.flush(); });

    launcher.initialize();
    std::unique_ptr<nl::Automation> automation;
    if (parser.isSet(automate)) {
        nl::AutomationOptions options;
        options.imports = parser.values(import_option);
        options.screenshot_dir = parser.value(screenshots);
        options.expect_entries = parser.isSet(expect_entries) ? parser.value(expect_entries).toInt() : -1;
        options.expect_ready = parser.isSet(expect_ready) ? parser.value(expect_ready).toInt() : -1;
        if (parser.isSet(job)) {
            options.job_mode = parser.value(job).section(QLatin1Char(':'), 0, 0);
            options.job_id = parser.value(job).section(QLatin1Char(':'), 1);
            options.job_seconds = parser.value(seconds).toInt();
        }
        automation = std::make_unique<nl::Automation>(launcher, engine, options);
        automation->start();
    }
    return app.exec();
}
