#include "automation.hpp"

#include "console.hpp"
#include "entry_model.hpp"
#include "launcher.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlApplicationEngine>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTextStream>
#include <QTimer>
#include <QUrl>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <memory>

namespace nl {
namespace {
std::atomic<int> qml_warnings{0};

void automation_message(QtMsgType type, const QMessageLogContext& context, const QString& message) {
    const char* name = "debug";
    switch (type) {
    case QtInfoMsg: name = "info"; break;
    case QtWarningMsg: name = "warning"; break;
    case QtCriticalMsg: name = "critical"; break;
    case QtFatalMsg: name = "fatal"; break;
    default: break;
    }
    const bool from_qml = message.contains(QLatin1String("qrc:/")) || message.contains(QLatin1String(".qml")) ||
                          (context.file != nullptr && QByteArray(context.file).endsWith(".qml"));
    if (type != QtDebugMsg && type != QtInfoMsg && from_qml) ++qml_warnings;
    std::fprintf(stderr, "qt %s: %s\n", name, message.toUtf8().constData());
    std::fflush(stderr);
    if (type == QtFatalMsg) std::abort();
}
QTextStream& out() {
    static QTextStream stream(stdout);
    return stream;
}
QQuickWindow* window_of(QQmlApplicationEngine& engine) {
    const auto roots = engine.rootObjects();
    return roots.isEmpty() ? nullptr : qobject_cast<QQuickWindow*>(roots.first());
}
} // namespace

void install_automation_message_handler() { qInstallMessageHandler(automation_message); }

Automation::Automation(Launcher& launcher, QQmlApplicationEngine& engine, AutomationOptions options, QObject* parent)
    : QObject(parent), launcher_(launcher), engine_(engine), options_(std::move(options)) {
    pages_ = {QStringLiteral("home"), QStringLiteral("library"), QStringLiteral("library-detail"), QStringLiteral("library-list"),
              QStringLiteral("console"), QStringLiteral("saves"), QStringLiteral("controls"), QStringLiteral("video"),
              QStringLiteral("diagnostics"), QStringLiteral("settings"), QStringLiteral("about")};
}

void Automation::start() {
    out() << "automation: data directory " << QDir::toNativeSeparators(launcher_.dataDir()) << Qt::endl;
    wait_idle([this] {
        out() << "automation: loaded " << launcher_.gameCount() << " games" << Qt::endl;
        const QString word = QCoreApplication::translate("Main", "Library");
        if ((launcher_.language() == QLatin1String("pt-BR") && word == QLatin1String("Library")) ||
            (launcher_.language() == QLatin1String("en") && word != QLatin1String("Library")))
            fail(QStringLiteral("the saved language was not applied"));
        if (launcher_.system().isEmpty()) fail(QStringLiteral("no status report: ") + launcher_.problem());
        if (!options_.imports.isEmpty()) launcher_.importPaths(options_.imports);
        wait_idle([this] {
            check_backend();
            step();
        });
    });
}

// Session settings, CLI arguments and which entries may start; no content or compiler is needed.
void Automation::check_backend() {
    const auto set = [this](const char* key, const QString& value) { return launcher_.setSessionSetting(QString::fromLatin1(key), value); };
    const auto before = launcher_.sessionSettings();
    if (!set("renderer", QStringLiteral("software")) || set("renderer", QStringLiteral("fast")) || set("console", QStringLiteral("../other")) ||
        set("unknown", {}) || launcher_.sessionSettings().value(QStringLiteral("renderer")) != QStringLiteral("software"))
        fail(QStringLiteral("session settings: validation"));
    set("renderer", before.value(QStringLiteral("renderer")).toString());

    const QJsonObject settings{{QStringLiteral("session"), QJsonObject{{QStringLiteral("renderer"), QStringLiteral("vulkan")},
                                                                      {QStringLiteral("console"), QStringLiteral("test-console")}}}};
    Entry game;
    game.system = QStringLiteral("vita");
    game.headerTitle = QStringLiteral("TEST00001");
    game.path = QStringLiteral("/games/TEST00001/sce_sys/param.sfo");
    game.status = QStringLiteral("ready");
    const auto arguments = [&](const Entry* e, const char* mode, const QString& license = {}) {
        return console::command(e, QString::fromLatin1(mode), settings, license).join(QLatin1Char(' '));
    };
    if (arguments(&game, "play") != QLatin1String("play TEST00001 --console test-console --renderer vulkan") ||
        arguments(nullptr, "prepare") != QLatin1String("prepare --console test-console") || game.libraryStatus() != QLatin1String("unprepared"))
        fail(QStringLiteral("commands: installed game or console"));
    game.status = QStringLiteral("package");
    game.path = QStringLiteral("/games/test.pkg");
    if (arguments(&game, "install", QStringLiteral("/games/work.bin")) !=
            QLatin1String("install /games/test.pkg --license /games/work.bin --console test-console") || game.isInstalled())
        fail(QStringLiteral("commands: package"));
    Entry homebrew;
    homebrew.system = QStringLiteral("homebrew");
    homebrew.path = QStringLiteral("/homebrew/test.self");
    if (!arguments(&homebrew, "play").startsWith(QLatin1String("play /homebrew/test.self "))) fail(QStringLiteral("commands: homebrew"));

    // A file is offered one next step at most, and never a start before its preparation.
    for (int i = 0; i < launcher_.games()->count(); ++i) {
        const auto id = launcher_.games()->idAt(i);
        const auto status = launcher_.entry(id).value(QStringLiteral("status")).toString();
        const auto actions = launcher_.actions(id);
        if (actions.value(QStringLiteral("canPlay")).toBool() && status != QLatin1String("ready")) fail(QStringLiteral("play offered for ") + status);
        if (actions.value(QStringLiteral("canInstall")).toBool() != (status == QLatin1String("package") && !launcher_.jobRunning()) &&
            launcher_.problem().isEmpty())
            fail(QStringLiteral("install offered for ") + status);
        out() << "automation: entry " << status << " " << launcher_.entry(id).value(QStringLiteral("title")).toString() << Qt::endl;
    }
    out() << "automation: settings, commands and actions ok" << Qt::endl;
}

void Automation::wait_idle(const std::function<void()>& next, int timeout_ms) {
    auto clock = std::make_shared<QElapsedTimer>();
    clock->start();
    auto timer = new QTimer(this);
    timer->setInterval(50);
    auto idle_ticks = std::make_shared<int>(0);
    connect(timer, &QTimer::timeout, this, [this, timer, clock, idle_ticks, next, timeout_ms] {
        if (launcher_.loaded() && launcher_.pendingTasks() == 0 && !launcher_.jobRunning()) ++*idle_ticks;
        else *idle_ticks = 0;
        if (*idle_ticks >= 3) {
            timer->stop();
            timer->deleteLater();
            next();
        } else if (clock->elapsed() > timeout_ms) {
            timer->stop();
            timer->deleteLater();
            fail(QStringLiteral("timed out waiting for background work"));
            finish();
        }
    });
    timer->start();
}

void Automation::step() {
    auto* window = window_of(engine_);
    if (window == nullptr) {
        fail(QStringLiteral("no window"));
        return finish();
    }
    if (pages_.isEmpty()) return run_job();
    const QString page = pages_.takeFirst();
    if (page == QLatin1String("library-detail") && !launcher_.gameCount()) return step();
    QVariant ok;
    if (!QMetaObject::invokeMethod(window, "automationShow", Q_RETURN_ARG(QVariant, ok), Q_ARG(QVariant, page)) || !ok.toBool())
        fail(QStringLiteral("page '%1' could not be shown").arg(page));
    QTimer::singleShot(options_.screenshot_dir.isEmpty() ? 150 : 900, this, [this, page] {
        auto* current = window_of(engine_);
        const QString shown = current ? current->property("currentPageName").toString() : QString();
        if (!page.startsWith(shown)) fail(QStringLiteral("expected page '%1', window shows '%2'").arg(page, shown));
        else out() << "automation: page " << page << " ok" << Qt::endl;
        capture(page);
        step();
    });
}

void Automation::run_job() {
    if (options_.job_id.isEmpty()) return finish();
    QString id = options_.job_id;
    options_.job_id.clear();
    const bool setup = options_.job_mode == QLatin1String("setup"), play = options_.job_mode == QLatin1String("play");
    for (int i = 0; i < launcher_.games()->count(); ++i)
        if (const auto entry = launcher_.games()->idAt(i); launcher_.entry(entry).value(QStringLiteral("headerTitle")) == id ||
                                                           launcher_.entry(entry).value(QStringLiteral("title")) == id) {
            id = entry;
            break;
        }
    if (!(setup ? launcher_.setupPaths(id.split(QLatin1Char('|'), Qt::SkipEmptyParts)) : play ? launcher_.play(id) : launcher_.prepare(id))) {
        fail(QStringLiteral("job refused: ") + launcher_.actions(id).value(QStringLiteral("reason")).toString());
        return finish();
    }
    out() << "automation: job started " << launcher_.jobTitle() << Qt::endl;
    auto* window = window_of(engine_);
    QVariant ok;
    if (window) QMetaObject::invokeMethod(window, "automationShow", Q_RETURN_ARG(QVariant, ok), Q_ARG(QVariant, QStringLiteral("job")));
    QTimer::singleShot(4000, this, [this] { capture(QStringLiteral("job-running")); });
    if (play && options_.job_seconds > 0) QTimer::singleShot(options_.job_seconds * 1000, &launcher_, &Launcher::stopJob);
    wait_idle([this] {
        if (launcher_.jobState() == QLatin1String("failed")) out() << launcher_.jobLog()->text().right(3000) << Qt::endl;
        out() << "automation: job " << launcher_.jobState() << ": " << launcher_.jobMessage() << " (renderer " << launcher_.jobRenderer() << ", "
              << qint64(launcher_.jobFinishedAt() - launcher_.jobStartedAt()) / 1000 << " s)" << Qt::endl;
        capture(QStringLiteral("job-finished"));
        if (launcher_.jobState() == QLatin1String("failed")) fail(QStringLiteral("job failed"));
        finish();
    }, 7200000);
}

void Automation::capture(const QString& name) {
    if (options_.screenshot_dir.isEmpty()) return;
    auto* window = window_of(engine_);
    if (window == nullptr) return;
    QDir().mkpath(options_.screenshot_dir);
    const QString file = QDir(options_.screenshot_dir).filePath(name + QStringLiteral(".png"));
    const QImage image = window->grabWindow();
    if (image.isNull() || !image.save(file)) fail(QStringLiteral("could not capture %1").arg(file));
    else out() << "automation: captured " << QDir::toNativeSeparators(file) << " (" << image.width() << "x" << image.height() << ")" << Qt::endl;
}

void Automation::fail(const QString& message) {
    ++failures_;
    out() << "automation: FAIL " << message << Qt::endl;
}

void Automation::finish() {
    const QString previous = launcher_.language();
    launcher_.setLanguage(QStringLiteral("pt-BR"));
    if (QCoreApplication::translate("Main", "Library") != QString::fromUtf8("Biblioteca"))
        fail(QStringLiteral("Portuguese translation unavailable"));
    launcher_.setLanguage(QStringLiteral("en"));
    if (QCoreApplication::translate("Main", "Library") != QStringLiteral("Library"))
        fail(QStringLiteral("English translation unavailable"));
    launcher_.setLanguage(previous);
    if (!QRegularExpression(QStringLiteral(R"(^\d+\.\d+\.\d+(-(preview|alpha|beta|rc|ci)\.\d+|-dev)?$)")).match(launcher_.version()).hasMatch())
        fail(QStringLiteral("version missing: ") + launcher_.version());

    launcher_.flush();
    // The library read back from disk is what the next start restores.
    QFile file(QDir(launcher_.dataDir()).filePath(QStringLiteral("library.json")));
    if (!file.open(QIODevice::ReadOnly)) {
        // Opening an empty, never-edited library need not create a file.
        if (options_.expect_entries > 0 || options_.expect_ready > 0 || file.exists() || launcher_.gameCount())
            fail(QStringLiteral("library.json was not written"));
    } else {
        const auto entries = QJsonDocument::fromJson(file.readAll()).object().value(QStringLiteral("entries")).toArray();
        // Whether an entry is prepared comes from the status report and is never persisted.
        const int ready = launcher_.readyCount();
        out() << "automation: persisted " << entries.size() << " entries (" << ready << " ready)" << Qt::endl;
        if (options_.expect_entries >= 0 && entries.size() != options_.expect_entries)
            fail(QStringLiteral("expected %1 persisted entries").arg(options_.expect_entries));
        if (options_.expect_ready >= 0 && ready != options_.expect_ready)
            fail(QStringLiteral("expected %1 ready entries").arg(options_.expect_ready));
    }
    if (const int warnings = qml_warnings.load(); warnings > 0) fail(QStringLiteral("%1 QML warning(s) reported").arg(warnings));
    out() << (failures_ == 0 ? "automation: passed" : "automation: failed") << Qt::endl;
    QCoreApplication::exit(failures_ == 0 ? 0 : 1);
}
} // namespace nl
