#include "launcher.hpp"

#include "console.hpp"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSysInfo>

#ifndef Q_OS_WIN
#include <csignal>
#include <sys/types.h>
#endif

namespace nl {
namespace {
constexpr int kLibrarySchema = 1;
constexpr int kProbeBatch = 24;
constexpr int kScanLimit = 20000;
// A session writes its save data and console state after its window closes.
constexpr int kSessionGrace = 20000, kJobGrace = 5000, kStopRetry = 2000;
const QString kConsole = QStringLiteral("vita:");

qint64 now_ms() { return QDateTime::currentMSecsSinceEpoch(); }

QJsonObject read_json(const QString& path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject{};
}

bool write_json(const QString& path, const QJsonObject& object) {
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) return false;
    file.write(QJsonDocument(object).toJson(QJsonDocument::Indented));
    return file.commit();
}

QString local_path(const QUrl& url) {
    if (url.isLocalFile()) return url.toLocalFile();
    return url.scheme().isEmpty() ? url.toString() : QString();
}

QString last_line(const QByteArray& text) { return QString::fromUtf8(text).trimmed().section(QLatin1Char('\n'), -1).trimmed(); }

// "PSVN_BLOCKED: reason" or "PSVN_BLOCKED pc=... reason" without the marker.
QString blocked_reason(const QString& line) {
    static const QRegularExpression marker(QStringLiteral("^PSVN_BLOCKED:?\\s+"));
    return QString(line).remove(marker);
}
} // namespace

Launcher::Launcher(QString root, QString data_dir, QString python_override, QObject* parent)
    : QObject(parent), root_(std::move(root)), data_dir_(std::move(data_dir)), python_override_(std::move(python_override)) {
    games_ = std::make_unique<EntryFilterModel>(&model_);
    recent_ = std::make_unique<EntryFilterModel>(&model_);
    recent_->setSortMode(QStringLiteral("recent"));
    recent_->setLimit(12);
    pool_.setMaxThreadCount(2);
    save_timer_.setSingleShot(true);
    save_timer_.setInterval(400);
    connect(&save_timer_, &QTimer::timeout, this, &Launcher::save_library);
    kill_timer_.setSingleShot(true);
    connect(&kill_timer_, &QTimer::timeout, this, [this] {
        // The window may have opened after the first request, so a session is asked again until its time is over.
        const bool force = !session_open() || (stop_waited_ += kStopRetry) >= kSessionGrace;
        kill_tree(force);
        if (!force) kill_timer_.start(kStopRetry);
    });
}

Launcher::~Launcher() {
    cancel_python_ = true;
    pool_.waitForDone();
    for (const auto& process : {probe_, status_query_, saves_query_})
        if (process) {
            process->disconnect(this);
            process->kill();
        }
    if (process_) process_->disconnect(this);
}

// ---------------------------------------------------------------- persistence

QString Launcher::data_file(const QString& name) const { return QDir(data_dir_).filePath(name); }
QString Launcher::cliDataDir() const { return QDir::toNativeSeparators(QDir(root_).filePath(QStringLiteral(".local"))); }

void Launcher::initialize() {
    QDir().mkpath(data_dir_);
    settings_ = read_json(data_file(QStringLiteral("settings.json")));
    emit settingsChanged(); // the window already exists with the defaults
    const auto library = read_json(data_file(QStringLiteral("library.json")));
    readonly_ = library.value(QStringLiteral("schema")).toInt(kLibrarySchema) > kLibrarySchema; // written by a newer version
    QVector<Entry> entries;
    QSet<QString> seen;
    for (const auto& value : library.value(QStringLiteral("entries")).toArray()) {
        Entry e = entry_from_json(value.toObject());
        if (e.path.isEmpty() || seen.contains(e.id)) continue;
        seen.insert(e.id);
        entries.push_back(e);
    }
    model_.reset(entries);
    // First start: the project's own content folders, where the README puts files.
    if (!settings_.contains(QStringLiteral("folders"))) {
        QJsonArray folders;
        for (const auto& relative : !automated_ ? console::default_folders() : QStringList{})
            if (const QString folder = QDir(root_).filePath(relative); QFileInfo(folder).isDir()) folders.push_back(QDir::cleanPath(folder));
        settings_.insert(QStringLiteral("folders"), folders);
        save_settings();
    }
    loaded_ = true;
    changed();
    checkSystem();
    refresh_files();
    if (scanOnStart()) scan(scan_roots(), false);
}

void Launcher::flush() {
    if (save_timer_.isActive()) save_library();
    if (!process_) return;
    const bool play = session_open();
    kill_tree(!play); // a session writes its state first; compilers do not outlive the launcher
    process_->waitForFinished(play ? kSessionGrace : kJobGrace);
}

void Launcher::save_library() {
    save_timer_.stop();
    if (readonly_) return;
    QJsonArray entries;
    for (const auto& e : model_.entries()) entries.push_back(to_json(e));
    if (!write_json(data_file(QStringLiteral("library.json")),
                    {{QStringLiteral("schema"), kLibrarySchema}, {QStringLiteral("entries"), entries}}))
        emit notify(QStringLiteral("error"), QStringLiteral("The library could not be saved"), data_file(QStringLiteral("library.json")), {});
}

void Launcher::save_settings() {
    settings_.insert(QStringLiteral("schema"), 1);
    write_json(data_file(QStringLiteral("settings.json")), settings_);
}

void Launcher::set_setting(const QString& key, const QJsonValue& value) {
    if (settings_.value(key) == value) return;
    if (value.isUndefined()) settings_.remove(key);
    else settings_.insert(key, value);
    save_settings();
    emit settingsChanged();
}

void Launcher::changed() {
    ++revision_;
    emit revisionChanged();
}

// ---------------------------------------------------------------- importing

void Launcher::importUrls(const QList<QUrl>& urls) {
    QStringList paths;
    for (const auto& url : urls)
        if (const auto path = local_path(url); !path.isEmpty()) paths << path;
    importPaths(paths);
}

void Launcher::importPaths(const QStringList& paths) {
    QStringList firmware, content;
    for (const auto& path : paths)
        (QFileInfo(path).suffix().compare(QLatin1String("pup"), Qt::CaseInsensitive) == 0 ? firmware : content) << path;
    if (!firmware.isEmpty()) setupPaths(firmware);
    scan(content, true);
}

void Launcher::addFolder(const QUrl& url) {
    const QString folder = QDir::cleanPath(local_path(url));
    if (folder.isEmpty() || !QFileInfo(folder).isDir()) return;
    QStringList list = folders();
    if (!list.contains(QDir::toNativeSeparators(folder), Qt::CaseInsensitive)) {
        list << folder;
        set_setting(QStringLiteral("folders"), QJsonArray::fromStringList(list));
    }
    scan({folder}, true);
}

void Launcher::removeFolder(const QString& folder) {
    QStringList list = folders();
    list.removeAll(folder);
    set_setting(QStringLiteral("folders"), QJsonArray::fromStringList(list));
}

void Launcher::rescan() {
    checkSystem();
    refresh_files();
    scan(scan_roots(), true);
}

// The user's folders and the games the CLI installed.
QStringList Launcher::scan_roots() const {
    QStringList roots = folders();
    const QString installed = QDir(root_).filePath(QStringLiteral(".local/ux0/app"));
    if (!automated_ && QFileInfo(installed).isDir()) roots << installed;
    return roots;
}

// Bounded recursive walk on a worker thread; the UI thread only applies results.
void Launcher::scan(const QStringList& paths, bool announce) {
    if (paths.isEmpty()) return;
    ++scans_;
    emit activityChanged();
    pool_.start([this, paths, announce] {
        const QStringList suffixes = console::scan_suffixes();
        QStringList files, rejected;
        for (const auto& path : paths) {
            const QFileInfo info(path);
            if (info.isFile()) {
                files << info.absoluteFilePath();
            } else if (!info.isDir()) {
                rejected << path;
            } else {
                QStringList found;
                QDirIterator it(path, QDir::Files | QDir::Readable | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);
                while (it.hasNext() && found.size() < kScanLimit) {
                    const QFileInfo file(it.next());
                    if (suffixes.contains(file.suffix().toLower())) found << file.absoluteFilePath();
                }
                files << console::select_files(found);
            }
        }
        QMetaObject::invokeMethod(this, [this, files, rejected, announce] {
            --scans_;
            emit activityChanged();
            add_files(files, rejected, announce);
        }, Qt::QueuedConnection);
    });
}

void Launcher::add_files(const QStringList& files, const QStringList& rejected, bool announce) {
    QStringList queue;
    int added = 0, known = 0;
    const QStringList suffixes = console::scan_suffixes();
    for (const auto& path : files) {
        const QFileInfo info(path);
        const QString id = entry_id(path);
        if (const Entry* existing = model_.find(id)) {
            ++known;
            // A package is identified again: its game may have been installed or removed since.
            if (existing->status == QLatin1String("missing") || existing->size != info.size() ||
                existing->modified != info.lastModified().toMSecsSinceEpoch() || info.suffix().compare(QLatin1String("pkg"), Qt::CaseInsensitive) == 0)
                queue << id;
            continue;
        }
        Entry e;
        e.id = id;
        e.path = QDir::cleanPath(info.absoluteFilePath());
        e.title = console::default_title(e.path);
        e.added = now_ms();
        e.size = info.size();
        e.modified = info.lastModified().toMSecsSinceEpoch();
        model_.upsert(e);
        if (announce && !suffixes.contains(info.suffix().toLower())) transient_.insert(id);
        queue << id;
        ++added;
    }
    if (announce) {
        if (added > 0)
            emit notify(QStringLiteral("success"), QStringLiteral("Added %1 item(s) to the library"),
                        QStringLiteral("Files stay where they are; they are being identified now."), QString::number(added));
        else if (known > 0)
            emit notify(QStringLiteral("info"), QStringLiteral("Your library is up to date"),
                        QStringLiteral("Changed files are identified again."), {});
        else
            emit notify(QStringLiteral("warning"), QStringLiteral("Nothing to add"),
                        rejected.isEmpty() ? QStringLiteral("No supported files were found.") : rejected.join(QLatin1Char('\n')), {});
    }
    if (added > 0) {
        changed();
        save_timer_.start();
    }
    queue_probe(queue);
}

// Files that vanished become "missing"; changed ones are identified again.
void Launcher::refresh_files() {
    QStringList queue;
    for (Entry e : model_.entries()) {
        const QFileInfo info(e.path);
        if (!info.isFile()) {
            if (e.status != QLatin1String("missing")) {
                e.status = QStringLiteral("missing");
                e.prepared = false;
                model_.upsert(e);
            }
            continue;
        }
        if (const QString cover = find_cover(e.path); cover != e.cover) {
            e.cover = cover;
            model_.upsert(e);
        }
        if (e.status == QLatin1String("pending") || e.status == QLatin1String("missing") || e.size != info.size() ||
            e.modified != info.lastModified().toMSecsSinceEpoch())
            queue << e.id;
    }
    changed();
    queue_probe(queue);
}

void Launcher::reidentify(const QString& id) { queue_probe({id}); }

// ---------------------------------------------------------------- CLI

void Launcher::start_cli(QProcess& process, const QStringList& arguments) {
    configure_child(process);
    auto env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("PYTHONUNBUFFERED"), QStringLiteral("1"));
    env.insert(QStringLiteral("PYTHONIOENCODING"), QStringLiteral("utf-8"));
    env.insert(QStringLiteral("PYTHONDONTWRITEBYTECODE"), QStringLiteral("1"));
    process.setProcessEnvironment(env);
    process.setWorkingDirectory(root_);
    process.start(python_.command.first(),
                  python_.command.mid(1) + QStringList{QDir(root_).filePath(QStringLiteral("scripts/session.py"))} + arguments);
}

QProcess* Launcher::query(const QStringList& arguments, int timeout_ms, std::function<void(const QByteArray&, const QString&)> done) {
    auto* process = new QProcess(this);
    auto* timeout = new QTimer(process);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, process, &QProcess::kill);
    timeout->start(timeout_ms);
    connect(process, &QProcess::finished, this, [process, done](int code, QProcess::ExitStatus status) {
        process->deleteLater();
        const bool ok = status == QProcess::NormalExit && code == 0;
        QString failure = ok ? QString() : blocked_reason(last_line(process->readAllStandardError()));
        if (!ok && failure.isEmpty()) failure = QStringLiteral("The project's CLI did not answer");
        done(process->readAllStandardOutput(), failure);
    });
    connect(process, &QProcess::errorOccurred, this, [process, done](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart) return;
        process->deleteLater();
        done({}, QStringLiteral("Python could not be started"));
    });
    start_cli(*process, arguments);
    return process;
}

// ---------------------------------------------------------------- identification

void Launcher::queue_probe(const QStringList& ids) {
    for (const auto& id : ids) {
        if (probe_pending_.contains(id)) continue;
        const Entry* e = model_.find(id);
        if (!e) continue;
        probe_pending_.insert(id);
        probe_queue_ << e->path;
    }
    emit activityChanged();
    pump_probes();
}

void Launcher::pump_probes() {
    if (probe_ || probe_queue_.isEmpty() || !python_.checked) return;
    if (!python_.ready()) {
        // Identification needs the project's importer; keep the entries and say why.
        const QStringList batch = probe_queue_;
        probe_queue_.clear();
        finish_probe_batch(batch, problem());
        return;
    }
    const QStringList batch = probe_queue_.mid(0, kProbeBatch);
    probe_queue_ = probe_queue_.mid(batch.size());
    probe_buffer_.clear();
    probe_ = query(QStringList{QStringLiteral("identify")} + batch, 180000, [this, batch](const QByteArray& rest, const QString& failure) {
        probe_buffer_ += rest;
        for (const auto& line : QString::fromUtf8(probe_buffer_).split(QLatin1Char('\n')))
            if (!line.trimmed().isEmpty()) on_probe_line(line.trimmed());
        probe_buffer_.clear();
        probe_ = nullptr;
        finish_probe_batch(batch, failure.isEmpty() ? QStringLiteral("The importer did not report this file") : failure);
        pump_probes();
    });
    connect(probe_, &QProcess::readyReadStandardOutput, this, [this, process = probe_.data()] {
        probe_buffer_ += process->readAllStandardOutput();
        qsizetype newline;
        while ((newline = probe_buffer_.indexOf('\n')) >= 0) {
            on_probe_line(QString::fromUtf8(probe_buffer_.left(newline)).trimmed());
            probe_buffer_.remove(0, newline + 1);
        }
    });
}

// Entries of a batch that got no record: identification failed for a stated reason.
void Launcher::finish_probe_batch(const QStringList& batch, const QString& failure) {
    for (const auto& path : batch) {
        const QString id = entry_id(path);
        if (!probe_pending_.remove(id)) continue;
        if (const Entry* e = model_.find(id)) {
            Entry copy = *e;
            copy.status = QStringLiteral("invalid");
            copy.error = failure;
            model_.upsert(copy);
        }
    }
    apply_status();
    emit activityChanged();
    changed();
    save_timer_.start();
}

void Launcher::on_probe_line(const QString& line) {
    const auto record = QJsonDocument::fromJson(line.toUtf8()).object();
    const QString path = record.value(QStringLiteral("path")).toString();
    if (path.isEmpty()) return;
    const QString id = entry_id(path);
    probe_pending_.remove(id);
    emit activityChanged();
    const Entry* found = model_.find(id);
    if (!found) return;
    const QFileInfo info(found->path);
    Entry e = *found;
    apply_probe(e, record);
    e.size = info.size();
    e.modified = info.lastModified().toMSecsSinceEpoch();
    e.cover = find_cover(e.path);
    const bool unrecognized = transient_.remove(id) && e.status == QLatin1String("invalid");
    // A file that belongs to something else (a save's param.sfo) is not listed on its own.
    if (unrecognized || record.value(QStringLiteral("skip")).toBool()) {
        model_.remove(id);
        if (unrecognized) emit notify(QStringLiteral("warning"), QStringLiteral("%1 was not recognized"), e.error, info.fileName());
    } else {
        model_.upsert(e);
    }
    changed();
    save_timer_.start();
}

// ---------------------------------------------------------------- library edits

void Launcher::removeEntry(const QString& id) {
    if (process_ && (job_entry_ == id || job_entry_ == kConsole + id)) return;
    if (!model_.remove(id)) return;
    emit entryRemoved(id);
    changed();
    save_timer_.start();
}

void Launcher::setFavorite(const QString& id, bool favorite) {
    if (const Entry* e = model_.find(id)) {
        Entry copy = *e;
        copy.favorite = favorite;
        model_.upsert(copy);
        changed();
        save_timer_.start();
    }
}

void Launcher::renameEntry(const QString& id, const QString& title) {
    if (const Entry* e = model_.find(id)) {
        Entry copy = *e;
        copy.customTitle = title.trimmed() == e->title ? QString() : title.trimmed();
        model_.upsert(copy);
        changed();
        save_timer_.start();
    }
}

QVariantMap Launcher::entry(const QString& id) const {
    const Entry* e = model_.find(id);
    return e ? e->toMap() : QVariantMap{};
}

// The game chosen last, else a prepared one, else any installed one.
QString Launcher::selectedGame() const {
    const Entry* chosen = model_.find(settings_.value(QStringLiteral("selected")).toString());
    if (chosen && chosen->isInstalled()) return chosen->id;
    QString first;
    for (const auto& e : model_.entries()) {
        if (!e.isInstalled()) continue;
        if (e.prepared) return e.id;
        if (first.isEmpty()) first = e.id;
    }
    return first;
}

bool Launcher::selectGame(const QString& id) {
    const Entry* e = model_.find(id);
    if (process_ || !e || !e->isInstalled()) return false;
    set_setting(QStringLiteral("selected"), id);
    changed();
    return true;
}

// ---------------------------------------------------------------- state for the UI

QVariantMap Launcher::brand() const { return console::brand(); }
QString Launcher::version() const { return QStringLiteral(LAUNCHER_VERSION); }
QString Launcher::platformName() const {
    return QSysInfo::prettyProductName() + QStringLiteral(" · ") + QSysInfo::currentCpuArchitecture();
}
QStringList Launcher::fileFilters() const { return console::file_filters(); }
QString Launcher::monoFamily() const {
    static const QString family = [] {
        const QStringList preferred{QStringLiteral("Cascadia Mono"), QStringLiteral("JetBrains Mono"), QStringLiteral("SF Mono"),
                                    QStringLiteral("Menlo"), QStringLiteral("Consolas"), QStringLiteral("DejaVu Sans Mono")};
        const QStringList available = QFontDatabase::families();
        for (const auto& name : preferred)
            if (available.contains(name)) return name;
        return QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
    }();
    return family;
}

int Launcher::gameCount() const {
    int n = 0;
    for (const auto& e : model_.entries()) n += e.kind == QLatin1String("game");
    return n;
}
int Launcher::readyCount() const {
    int n = 0;
    for (const auto& e : model_.entries()) n += e.kind == QLatin1String("game") && e.libraryStatus() == QLatin1String("ready");
    return n;
}
int Launcher::attentionCount() const {
    int n = 0;
    for (const auto& e : model_.entries())
        n += e.kind == QLatin1String("game") && e.libraryStatus() != QLatin1String("ready") && e.status != QLatin1String("pending");
    return n;
}
int Launcher::favoriteCount() const {
    int n = 0;
    for (const auto& e : model_.entries()) n += e.kind == QLatin1String("game") && e.favorite;
    return n;
}

QString Launcher::problem() const {
    if (python_.checked && !python_.ready()) return QStringLiteral("Python 3.11 or newer was not found");
    if (const auto text = system_.value(QStringLiteral("problem")).toString(); !text.isEmpty()) return text;
    return system_.value(QStringLiteral("tools")).toMap().value(QStringLiteral("problem")).toString();
}

QVariantList Launcher::tools() const {
    QVariantList list{QVariantMap{{QStringLiteral("name"), QStringLiteral("Python")}, {QStringLiteral("found"), python_.ready()},
                                  {QStringLiteral("path"), python_.command.join(QLatin1Char(' '))}, {QStringLiteral("version"), python_.version}}};
    for (const auto& item : system_.value(QStringLiteral("tools")).toMap().value(QStringLiteral("items")).toList()) list << item;
    return list;
}

QString Launcher::target_of(const QString& id) const {
    const Entry* e = model_.find(id);
    return e && e->isInstalled() ? kConsole + id : id;
}

QVariantMap Launcher::actions(const QString& requested) const {
    const QString id = target_of(requested);
    const bool shell = id.startsWith(kConsole);
    const Entry* e = model_.find(shell ? id.mid(kConsole.size()) : id);
    QVariantMap state{{QStringLiteral("target"), id}, {QStringLiteral("installed"), shell}, {QStringLiteral("canInstall"), false},
                      {QStringLiteral("needsLicense"), false}, {QStringLiteral("canPrepare"), false}, {QStringLiteral("canPlay"), false},
                      {QStringLiteral("needsSetup"), false}, {QStringLiteral("reason"), QString()}};
    const auto refuse = [&state](const QString& reason) {
        state.insert(QStringLiteral("reason"), reason);
        return state;
    };
    if (!e && id != kConsole) return refuse(QStringLiteral("Not in the library"));
    if (process_ && job_entry_ == id)
        return refuse(job_mode_ == QLatin1String("play") ? QStringLiteral("The session is running") : QStringLiteral("Preparing now"));
    if (e && e->status == QLatin1String("pending")) return refuse(QStringLiteral("Still being identified"));
    if (e && e->status == QLatin1String("missing")) return refuse(QStringLiteral("The file is missing: reconnect its drive or remove the entry"));
    if (e && e->status == QLatin1String("invalid")) return refuse(QStringLiteral("The file was not recognized by the importer"));
    if (e && e->status == QLatin1String("unsupported")) return refuse(QStringLiteral("This item cannot be prepared"));
    if (python_.checked && !python_.ready()) return refuse(problem());
    if (system_.isEmpty()) return refuse(QStringLiteral("Checking tools…"));
    const auto tools = system_.value(QStringLiteral("tools")).toMap();
    const bool homebrew = e && e->system == QLatin1String("homebrew");
    if (!homebrew)
        if (const auto missing = system_.value(QStringLiteral("problem")).toString(); !missing.isEmpty()) {
            state.insert(QStringLiteral("needsSetup"), true);
            return refuse(missing);
        }
    if (process_) return refuse(QStringLiteral("Another job is running"));
    if (e && e->status == QLatin1String("package")) {
        state.insert(QStringLiteral("canInstall"), true);
        state.insert(QStringLiteral("needsLicense"), e->reasonCode == QLatin1String("needs-license"));
        return refuse(QStringLiteral("Install the package first"));
    }
    if (!tools.value(QStringLiteral("ready")).toBool()) {
        state.insert(QStringLiteral("needsSetup"), true);
        return refuse(tools.value(QStringLiteral("problem")).toString());
    }
    state.insert(QStringLiteral("canPrepare"), true);
    const bool ready = homebrew || (e ? e->prepared
                                      : system_.value(QStringLiteral("prepared")).toMap().value(QString()).toMap().value(QStringLiteral("current")).toBool());
    state.insert(QStringLiteral("canPlay"), ready);
    return ready ? state : refuse(e ? QStringLiteral("Prepare the game before playing") : QStringLiteral("Prepare the console before starting"));
}

// ---------------------------------------------------------------- system

void Launcher::checkSystem() {
    if (finding_python_) return;
    finding_python_ = true;
    cancel_python_ = false;
    emit activityChanged();
    const QString chosen = python_override_.isEmpty() ? pythonPath() : python_override_;
    pool_.start([this, chosen] {
        Python found = find_python(chosen, root_);
        QString failure;
        if (!found.ready() && chosen.isEmpty() && !automated_) {
            QMetaObject::invokeMethod(this, [this] {
                installing_python_ = true;
                begin_job(kConsole, QStringLiteral("PS Vita"), QStringLiteral("setup"), QStringLiteral("Downloading Python"));
            }, Qt::QueuedConnection);
            failure = install_python(root_, cancel_python_, [this](double progress) {
                QMetaObject::invokeMethod(this, [this, progress] {
                    job_progress_ = progress;
                    emit jobChanged();
                }, Qt::QueuedConnection);
            });
            if (failure.isEmpty()) found = find_python(chosen, root_);
        }
        QMetaObject::invokeMethod(this, [this, found, failure] {
            if (installing_python_) {
                end_python(failure);
                tools_requested_ = job_stopping_; // a cancelled download asks for nothing else
            }
            python_ = found;
            finding_python_ = false;
            if (python_.ready()) {
                // Entries that could not be identified without Python get another try.
                QStringList retry;
                for (const auto& e : model_.entries())
                    if (e.status == QLatin1String("pending") || (e.status == QLatin1String("invalid") && e.error.contains(QLatin1String("Python"))))
                        retry << e.id;
                queue_probe(retry);
                request_status();
            }
            pump_probes();
            changed();
            emit activityChanged();
        }, Qt::QueuedConnection);
    });
}

void Launcher::request_status() {
    if (!python_.ready()) return;
    if (status_query_) {
        status_again_ = true;
        return;
    }
    QStringList arguments{QStringLiteral("status")};
    if (const auto console = sessionSettings().value(QStringLiteral("console")).toString(); !console.isEmpty())
        arguments << QStringLiteral("--console") << console;
    status_query_ = query(arguments, 60000, [this](const QByteArray& answer, const QString& failure) {
        status_query_ = nullptr;
        const auto report = QJsonDocument::fromJson(answer).object().toVariantMap();
        system_ = report.isEmpty() ? QVariantMap{{QStringLiteral("problem"), failure.isEmpty() ? QStringLiteral("The project's CLI did not answer") : failure}}
                                   : report;
        apply_status();
        changed();
        emit activityChanged();
        if (status_again_) {
            status_again_ = false;
            request_status();
        } else {
            refresh_saves();
            install_missing_tools();
        }
    });
    emit activityChanged();
}

// The user brings the firmware and the games; everything else installs by itself (D52).
void Launcher::install_missing_tools() {
    if (process_ || !python_.ready() || system_.value(QStringLiteral("setup")).toList().isEmpty()) return;
    bool missing = !setup_queue_.isEmpty();
    if (!automated_ && !tools_requested_ && system_.value(QStringLiteral("tools")).toMap().value(QStringLiteral("supported")).toBool())
        for (const auto& value : system_.value(QStringLiteral("setup")).toList()) {
            const auto step = value.toMap();
            const auto id = step.value(QStringLiteral("id")).toString();
            missing = missing || (!step.value(QStringLiteral("done")).toBool() && (id == QLatin1String("compiler") || id == QLatin1String("converter")));
        }
    tools_requested_ = true;
    if (missing) setupPaths(std::exchange(setup_queue_, {}));
}

// A game is ready when its native code matches this checkout and it is on the selected console's memory card.
void Launcher::apply_status() {
    const auto prepared = system_.value(QStringLiteral("prepared")).toMap();
    QStringList card;
    for (const auto& value : system_.value(QStringLiteral("consoles")).toList())
        if (const auto console = value.toMap(); console.value(QStringLiteral("id")) == system_.value(QStringLiteral("console")))
            card = console.value(QStringLiteral("titles")).toStringList();
    for (Entry e : model_.entries()) {
        const bool game = e.system == QLatin1String("vita");
        const auto artifact = prepared.value(game ? e.headerTitle : e.sha256).toMap();
        const bool ready = artifact.value(QStringLiteral("current")).toBool() && (!game || card.contains(e.headerTitle));
        const qint64 at = artifact.value(QStringLiteral("at")).toLongLong();
        if (ready == e.prepared && at == e.preparedAt) continue;
        e.prepared = ready;
        e.preparedAt = at;
        model_.upsert(e);
    }
}

void Launcher::setPythonPath(const QUrl& file) {
    set_setting(QStringLiteral("pythonPath"), QDir::toNativeSeparators(local_path(file)));
    checkSystem();
}

void Launcher::clearPythonPath() {
    set_setting(QStringLiteral("pythonPath"), QJsonValue::Undefined);
    checkSystem();
}

// ---------------------------------------------------------------- saves

void Launcher::refresh_saves() {
    if (saves_query_ || !python_.ready() || system_.value(QStringLiteral("console")).toString().isEmpty()) return;
    const QString console = system_.value(QStringLiteral("console")).toString();
    saves_query_ = query({QStringLiteral("saves"), QStringLiteral("--console"), console}, 30000, [this, console](const QByteArray& answer, const QString&) {
        saves_query_ = nullptr;
        saves_ = QJsonDocument::fromJson(answer).array().toVariantList();
        emit savesChanged();
        emit activityChanged();
        if (console != system_.value(QStringLiteral("console")).toString()) refresh_saves();
    });
}

bool Launcher::exportSave(const QString& name, const QUrl& folder) {
    const QString target = local_path(folder);
    if (!python_.ready() || target.isEmpty()) return false;
    query({QStringLiteral("export-save"), name, QStringLiteral("--console"), system_.value(QStringLiteral("console")).toString(),
           QStringLiteral("--to"), target}, 60000, [this, name, target](const QByteArray&, const QString& failure) {
        if (failure.isEmpty())
            emit notify(QStringLiteral("success"), QStringLiteral("Save exported"), QDir::toNativeSeparators(QDir(target).filePath(name)), {});
        else
            emit notify(QStringLiteral("error"), QStringLiteral("The save could not be exported"), failure, {});
    });
    return true;
}

// ---------------------------------------------------------------- jobs

bool Launcher::install(const QString& id, const QUrl& license) { return start_job(id, QStringLiteral("install"), local_path(license)); }
bool Launcher::setup(const QList<QUrl>& files) {
    QStringList paths;
    for (const auto& url : files)
        if (const auto path = local_path(url); !path.isEmpty()) paths << path;
    return setupPaths(paths);
}
bool Launcher::setupPaths(const QStringList& files) {
    if (jobRunning() && job_mode_ == QLatin1String("setup") && !files.isEmpty()) {
        setup_queue_ << files;
        emit notify(QStringLiteral("info"), QStringLiteral("Files received"), QStringLiteral("They are converted after the current step"), {});
        return true;
    }
    if (!jobRunning() && !python_.ready() && !automated_ && pythonPath().isEmpty() && python_override_.isEmpty()) {
        // Python comes first; the files wait for it.
        setup_queue_ << files;
        tools_requested_ = false;
        checkSystem();
        return true;
    }
    if (jobRunning() || !python_.ready()) {
        emit notify(QStringLiteral("warning"), QStringLiteral("Cannot start"),
                    jobRunning() ? QStringLiteral("Another job is running") : problem(), {});
        return false;
    }
    run_job(kConsole, QStringLiteral("PS Vita"), QStringLiteral("setup"), QStringList{QStringLiteral("setup")} + files);
    return true;
}
bool Launcher::createConsole(const QString& model) {
    if (jobRunning() || !python_.ready()) {
        emit notify(QStringLiteral("warning"), QStringLiteral("Cannot start"),
                    jobRunning() ? QStringLiteral("Another job is running") : problem(), {});
        return false;
    }
    run_job(kConsole, QStringLiteral("PS Vita"), QStringLiteral("setup"), {QStringLiteral("create-console"), model});
    return true;
}
bool Launcher::prepare(const QString& id) { return start_job(id, QStringLiteral("prepare")); }
bool Launcher::play(const QString& id) { return start_job(id, QStringLiteral("play")); }

bool Launcher::start_job(const QString& requested, const QString& mode, const QString& license) {
    const QString id = target_of(requested);
    const auto state = actions(id);
    const bool allowed = state.value(mode == QLatin1String("play")      ? QStringLiteral("canPlay")
                                     : mode == QLatin1String("prepare") ? QStringLiteral("canPrepare")
                                                                        : QStringLiteral("canInstall")).toBool() &&
                         (!state.value(QStringLiteral("needsLicense")).toBool() || !license.isEmpty());
    if (!allowed) {
        emit notify(QStringLiteral("warning"), QStringLiteral("Cannot start"), state.value(QStringLiteral("reason")).toString(), {});
        return false;
    }
    const QString entry_key = id.startsWith(kConsole) ? id.mid(kConsole.size()) : id;
    QString title = QStringLiteral("PS Vita");
    QStringList arguments = console::command(nullptr, mode, settings_);
    if (const Entry* e = model_.find(entry_key)) {
        title = e->displayTitle();
        arguments = console::command(e, mode, settings_, license);
        if (e->isInstalled()) selectGame(e->id);
        if (mode == QLatin1String("play")) {
            Entry copy = *model_.find(entry_key);
            copy.lastPlayed = now_ms();
            ++copy.playCount;
            model_.upsert(copy);
            save_timer_.start();
        }
    }
    run_job(id, title, mode, arguments);
    return true;
}

void Launcher::begin_job(const QString& id, const QString& title, const QString& mode, const QString& stage) {
    job_entry_ = id;
    job_title_ = title;
    job_mode_ = mode;
    job_state_ = QStringLiteral("running");
    job_stage_ = stage;
    job_message_.clear();
    job_error_.clear();
    job_renderer_.clear();
    job_progress_ = -1;
    job_started_ = now_ms();
    job_finished_ = 0;
    job_stopping_ = false;
    job_buffer_.clear();
    job_visible_ = true;
    log_.clear();
    emit jobChanged();
    changed();
}

void Launcher::end_python(const QString& failure) {
    installing_python_ = false;
    job_finished_ = now_ms();
    job_state_ = job_stopping_ ? QStringLiteral("stopped") : failure.isEmpty() ? QStringLiteral("succeeded") : QStringLiteral("failed");
    job_message_ = job_stopping_ ? QStringLiteral("The setup was cancelled") : failure.isEmpty() ? QStringLiteral("Setup step finished")
                                                                                 : failure.section(QStringLiteral(": "), 0, 0);
    log_.append(job_stopping_ || failure.isEmpty() ? job_message_ : failure);
    emit jobChanged();
}

void Launcher::run_job(const QString& id, const QString& title, const QString& mode, const QStringList& arguments) {
    auto* process = new QProcess(this);
    process_ = process;
    process->setProcessChannelMode(QProcess::MergedChannels);
    connect(process, &QProcess::readyReadStandardOutput, this, &Launcher::on_job_output);
    connect(process, &QProcess::finished, this, &Launcher::on_job_finished);
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart && process == process_) {
            job_error_ = QStringLiteral("Python could not be started");
            on_job_finished(-1, QProcess::CrashExit);
        }
    });
    begin_job(id, title, mode, QStringLiteral("Starting…"));
    log_.append(QStringLiteral("$ python scripts/session.py ") + arguments.join(QLatin1Char(' ')));
    start_cli(*process, arguments);
}

void Launcher::on_job_output() {
    if (!process_) return;
    job_buffer_ += process_->readAllStandardOutput();
    bool updated = false;
    static const QRegularExpression progress(QStringLiteral(R"(^\[(\d+)/(\d+)\])"));
    qsizetype newline;
    while ((newline = job_buffer_.indexOf('\n')) >= 0) {
        QString line = QString::fromUtf8(job_buffer_.left(newline));
        job_buffer_.remove(0, newline + 1);
        line.remove(QLatin1Char('\r'));
        if (line.isEmpty()) continue;
        log_.append(line);
        // The first reason is the cause; later lines report that the session ended.
        if (job_error_.isEmpty() && line.startsWith(QLatin1String("PSVN_BLOCKED"))) job_error_ = blocked_reason(line);
        if (line.startsWith(QLatin1String("renderer="))) job_renderer_ = line.mid(9);
        const QString stage = console::stage(line);
        if (!stage.isEmpty() && stage != job_stage_) {
            job_stage_ = stage;
            job_progress_ = -1;
            updated = true;
        }
        if (const auto match = progress.match(line); match.hasMatch() && match.captured(2).toDouble() > 0) {
            job_progress_ = match.captured(1).toDouble() / match.captured(2).toDouble();
            updated = true;
        }
    }
    if (updated) emit jobChanged();
}

void Launcher::on_job_finished(int code, QProcess::ExitStatus status) {
    if (!process_) return;
    on_job_output();
    kill_timer_.stop();
    process_->deleteLater();
    process_ = nullptr;
    job_finished_ = now_ms();
    const bool play = job_mode_ == QLatin1String("play"), install = job_mode_ == QLatin1String("install"),
               setup = job_mode_ == QLatin1String("setup");
    QString result = QStringLiteral("ok");
    if (status == QProcess::NormalExit && code == 0) {
        job_state_ = QStringLiteral("succeeded");
        job_message_ = play ? QStringLiteral("The session ended normally") : install ? QStringLiteral("The game is installed")
                       : setup ? QStringLiteral("Setup step finished") : QStringLiteral("Ready to play");
        job_progress_ = 1;
    } else if (job_stopping_) {
        job_state_ = result = QStringLiteral("stopped");
        job_message_ = play ? QStringLiteral("The session was closed") : install ? QStringLiteral("The installation was cancelled")
                       : setup ? QStringLiteral("The setup was cancelled") : QStringLiteral("Preparation was cancelled");
    } else {
        job_state_ = result = QStringLiteral("failed");
        job_message_ = job_error_.isEmpty() ? QStringLiteral("Exited with code %1").arg(code) : job_error_;
    }
    log_.append(QStringLiteral("# exit code %1").arg(code));
    if (const Entry* e = model_.find(job_entry_.startsWith(kConsole) ? job_entry_.mid(kConsole.size()) : job_entry_); e && !install) {
        Entry copy = *e;
        copy.lastResult = result;
        model_.upsert(copy);
        save_timer_.start();
    }
    emit notify(result == QLatin1String("ok") ? QStringLiteral("success") : result == QLatin1String("failed") ? QStringLiteral("error") : QStringLiteral("warning"),
                job_title_, job_message_, {});
    emit jobChanged();
    changed();
    // What is prepared, installed and saved may have changed.
    request_status();
    if (install) scan(scan_roots(), false);
}

void Launcher::stopJob() {
    if (!jobRunning() || job_stopping_) return;
    setup_queue_.clear();
    job_stopping_ = true;
    job_stage_ = QStringLiteral("Stopping…");
    emit jobChanged();
    cancel_python_ = installing_python_;
    if (!process_) return;
    stop_waited_ = 0;
    // Before the runtime reports its renderer there is no window to close and no console state to write.
    kill_tree(job_mode_ == QLatin1String("play") && !session_open());
    kill_timer_.start(session_open() ? kStopRetry : kJobGrace);
}

// Windows: taskkill without /F asks each window of the tree to close, so the session writes
// its state; /F follows after a grace period.
void Launcher::kill_tree(bool force) {
    if (!process_) return;
    const qint64 pid = process_->processId();
    if (pid <= 0) return;
#ifdef Q_OS_WIN
    QStringList arguments{QStringLiteral("/PID"), QString::number(pid), QStringLiteral("/T")};
    if (force) arguments << QStringLiteral("/F");
    QProcess killer;
    configure_child(killer);
    killer.start(QStringLiteral("taskkill"), arguments);
    killer.waitForFinished(5000);
    if (force && process_) process_->kill();
#else
    ::kill(-static_cast<pid_t>(pid), force ? SIGKILL : SIGTERM);
#endif
}

void Launcher::dismissJob() {
    if (jobRunning()) return;
    job_visible_ = false;
    emit jobChanged();
}

// ---------------------------------------------------------------- settings

QString Launcher::language() const { return settings_.value(QStringLiteral("language")).toString(QStringLiteral("auto")); }
void Launcher::setLanguage(const QString& v) { set_setting(QStringLiteral("language"), v); }
QString Launcher::libraryView() const { return settings_.value(QStringLiteral("libraryView")).toString(QStringLiteral("grid")); }
void Launcher::setLibraryView(const QString& v) { set_setting(QStringLiteral("libraryView"), v); }
QString Launcher::librarySort() const { return settings_.value(QStringLiteral("librarySort")).toString(QStringLiteral("title")); }
void Launcher::setLibrarySort(const QString& v) { set_setting(QStringLiteral("librarySort"), v); }
bool Launcher::reduceMotion() const { return settings_.value(QStringLiteral("reduceMotion")).toBool(false); }
void Launcher::setReduceMotion(bool v) { set_setting(QStringLiteral("reduceMotion"), v); }
bool Launcher::scanOnStart() const { return settings_.value(QStringLiteral("scanOnStart")).toBool(true); }
void Launcher::setScanOnStart(bool v) { set_setting(QStringLiteral("scanOnStart"), v); }
QString Launcher::pythonPath() const { return settings_.value(QStringLiteral("pythonPath")).toString(); }
QStringList Launcher::folders() const {
    QStringList list;
    for (const auto& value : settings_.value(QStringLiteral("folders")).toArray()) list << QDir::toNativeSeparators(value.toString());
    return list;
}
QVariantMap Launcher::sessionSettings() const { return console::session_settings(settings_); }
bool Launcher::setSessionSetting(const QString& key, const QVariant& value) {
    if (!console::session_setting_valid(key, value)) return false;
    auto session = settings_.value(QStringLiteral("session")).toObject();
    session.insert(key, QJsonValue::fromVariant(value));
    set_setting(QStringLiteral("session"), session);
    if (key == QLatin1String("console")) request_status();
    return true;
}
void Launcher::resetSessionSettings() {
    set_setting(QStringLiteral("session"), QJsonValue::Undefined);
    request_status();
}

// ---------------------------------------------------------------- helpers

void Launcher::openFolder(const QString& path) const {
    const QFileInfo info(path);
    if (!info.exists()) return;
#ifdef Q_OS_WIN
    if (info.isFile()) {
        QProcess::startDetached(QStringLiteral("explorer.exe"), {QStringLiteral("/select,"), QDir::toNativeSeparators(info.absoluteFilePath())});
        return;
    }
#endif
    QDesktopServices::openUrl(QUrl::fromLocalFile(info.isFile() ? info.absolutePath() : info.absoluteFilePath()));
}
void Launcher::openUrl(const QString& url) const { QDesktopServices::openUrl(QUrl(url)); }
void Launcher::openProjectFile(const QString& relative) const { openFolder(QDir(root_).filePath(relative)); }
void Launcher::copyText(const QString& text) const { QGuiApplication::clipboard()->setText(text); }
QString Launcher::fileUrl(const QString& path) const { return path.isEmpty() ? QString() : QUrl::fromLocalFile(path).toString(); }

QString Launcher::formatSize(double bytes) const {
    const QLocale locale = language() == QLatin1String("pt-BR") ? QLocale(QLocale::Portuguese, QLocale::Brazil) : QLocale();
    return locale.formattedDataSize(static_cast<qint64>(bytes), 1, QLocale::DataSizeTraditionalFormat);
}
QString Launcher::formatDate(double ms) const {
    if (ms <= 0) return {};
    const QLocale locale = language() == QLatin1String("pt-BR") ? QLocale(QLocale::Portuguese, QLocale::Brazil)
                         : language() == QLatin1String("en") ? QLocale(QLocale::English, QLocale::UnitedStates) : QLocale();
    return locale.toString(QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(ms)), QLocale::ShortFormat);
}
QString Launcher::formatDuration(double ms) const {
    const qint64 seconds = static_cast<qint64>(ms / 1000);
    return seconds >= 3600 ? QStringLiteral("%1:%2:%3").arg(seconds / 3600).arg(seconds / 60 % 60, 2, 10, QLatin1Char('0')).arg(seconds % 60, 2, 10, QLatin1Char('0'))
                           : QStringLiteral("%1:%2").arg(seconds / 60).arg(seconds % 60, 2, 10, QLatin1Char('0'));
}
} // namespace nl
