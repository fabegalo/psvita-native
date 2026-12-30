#pragma once
// The backend exposed to QML as the Launcher singleton. It keeps a library of references,
// identifies files with the project's own importer (scripts/session.py) and runs one CLI job at
// a time: a package installation, an offline preparation or a native session. It never decodes
// or executes guest code, and it never draws a substitute for the console's own interface.
#include "entry_model.hpp"
#include "host.hpp"
#include "log_model.hpp"

#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QSet>
#include <QThreadPool>
#include <QTimer>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

#include <atomic>
#include <functional>
#include <memory>

namespace nl {
class Launcher : public QObject {
    Q_OBJECT
    Q_PROPERTY(nl::EntryFilterModel* games READ games CONSTANT)
    Q_PROPERTY(nl::EntryFilterModel* recentGames READ recentGames CONSTANT)
    Q_PROPERTY(nl::LogModel* jobLog READ jobLog CONSTANT)
    Q_PROPERTY(QVariantMap brand READ brand CONSTANT)
    Q_PROPERTY(QString version READ version CONSTANT)
    Q_PROPERTY(QString root READ root CONSTANT)
    Q_PROPERTY(QString dataDir READ dataDir CONSTANT)
    Q_PROPERTY(QString cliDataDir READ cliDataDir CONSTANT)
    Q_PROPERTY(QString platformName READ platformName CONSTANT)
    Q_PROPERTY(QStringList fileFilters READ fileFilters CONSTANT)
    Q_PROPERTY(QString monoFamily READ monoFamily CONSTANT)
    Q_PROPERTY(int revision READ revision NOTIFY revisionChanged)
    Q_PROPERTY(int pendingTasks READ pendingTasks NOTIFY activityChanged)
    Q_PROPERTY(int probeCount READ probeCount NOTIFY activityChanged)
    Q_PROPERTY(int scanCount READ scanCount NOTIFY activityChanged)
    Q_PROPERTY(int gameCount READ gameCount NOTIFY revisionChanged)
    Q_PROPERTY(int readyCount READ readyCount NOTIFY revisionChanged)
    Q_PROPERTY(int attentionCount READ attentionCount NOTIFY revisionChanged)
    Q_PROPERTY(int favoriteCount READ favoriteCount NOTIFY revisionChanged)
    // `session.py status`: firmware, consoles, tools and what is prepared.
    Q_PROPERTY(QVariantMap system READ system NOTIFY revisionChanged)
    Q_PROPERTY(bool checking READ checking NOTIFY activityChanged)
    Q_PROPERTY(bool pythonFound READ pythonFound NOTIFY activityChanged)
    Q_PROPERTY(QString problem READ problem NOTIFY revisionChanged) // first missing requirement (English)
    Q_PROPERTY(QVariantList tools READ tools NOTIFY revisionChanged)
    // The installed game the console starts with, or empty without games.
    Q_PROPERTY(QString selectedGame READ selectedGame NOTIFY revisionChanged)
    // Save data on the console's memory card, newest first (`session.py saves`).
    Q_PROPERTY(QVariantList saves READ saves NOTIFY savesChanged)
    // Job: one installation, preparation or session at a time.
    Q_PROPERTY(bool jobVisible READ jobVisible NOTIFY jobChanged)
    Q_PROPERTY(bool jobRunning READ jobRunning NOTIFY jobChanged)
    Q_PROPERTY(QString jobEntryId READ jobEntryId NOTIFY jobChanged)
    Q_PROPERTY(QString jobTitle READ jobTitle NOTIFY jobChanged)
    Q_PROPERTY(QString jobMode READ jobMode NOTIFY jobChanged)
    Q_PROPERTY(QString jobState READ jobState NOTIFY jobChanged)
    Q_PROPERTY(QString jobStage READ jobStage NOTIFY jobChanged)
    Q_PROPERTY(QString jobMessage READ jobMessage NOTIFY jobChanged)
    Q_PROPERTY(QString jobRenderer READ jobRenderer NOTIFY jobChanged)
    Q_PROPERTY(double jobProgress READ jobProgress NOTIFY jobChanged)
    Q_PROPERTY(double jobStartedAt READ jobStartedAt NOTIFY jobChanged)
    Q_PROPERTY(double jobFinishedAt READ jobFinishedAt NOTIFY jobChanged)
    // Settings
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY settingsChanged)
    Q_PROPERTY(QString libraryView READ libraryView WRITE setLibraryView NOTIFY settingsChanged)
    Q_PROPERTY(QString librarySort READ librarySort WRITE setLibrarySort NOTIFY settingsChanged)
    Q_PROPERTY(bool reduceMotion READ reduceMotion WRITE setReduceMotion NOTIFY settingsChanged)
    Q_PROPERTY(bool scanOnStart READ scanOnStart WRITE setScanOnStart NOTIFY settingsChanged)
    Q_PROPERTY(QString pythonPath READ pythonPath NOTIFY settingsChanged)
    Q_PROPERTY(QStringList folders READ folders NOTIFY settingsChanged)
    Q_PROPERTY(QVariantMap sessionSettings READ sessionSettings NOTIFY settingsChanged) // renderer, console

public:
    Launcher(QString root, QString data_dir, QString python_override, QObject* parent = nullptr);
    ~Launcher() override;

    // Automated runs use explicit content only.
    void setAutomated(bool enabled) { automated_ = enabled; }
    void initialize();
    void flush();

    EntryFilterModel* games() { return games_.get(); }
    EntryFilterModel* recentGames() { return recent_.get(); }
    LogModel* jobLog() { return &log_; }
    QVariantMap brand() const;
    QString version() const;
    QString root() const { return root_; }
    QString dataDir() const { return data_dir_; }
    QString cliDataDir() const;
    QString platformName() const;
    QStringList fileFilters() const;
    QString monoFamily() const;
    bool loaded() const { return loaded_; }
    int revision() const { return revision_; }
    int pendingTasks() const { return scans_ + probeCount() + (checking() ? 1 : 0); }
    int probeCount() const { return static_cast<int>(probe_pending_.size()); }
    int scanCount() const { return scans_; }
    int gameCount() const;
    int readyCount() const;
    int attentionCount() const;
    int favoriteCount() const;
    QVariantMap system() const { return system_; }
    bool pythonFound() const { return python_.ready(); }
    bool checking() const { return finding_python_ || status_query_ || saves_query_; }
    QString problem() const;
    QVariantList tools() const;
    QString selectedGame() const;
    QVariantList saves() const { return saves_; }

    bool jobVisible() const { return job_visible_; }
    bool jobRunning() const { return process_ || installing_python_; }
    QString jobEntryId() const { return job_entry_; }
    QString jobTitle() const { return job_title_; }
    QString jobMode() const { return job_mode_; }
    QString jobState() const { return job_state_; }
    QString jobStage() const { return job_stage_; }
    QString jobMessage() const { return job_message_; }
    QString jobRenderer() const { return job_renderer_; }
    double jobProgress() const { return job_progress_; }
    double jobStartedAt() const { return static_cast<double>(job_started_); }
    double jobFinishedAt() const { return static_cast<double>(job_finished_); }

    QString language() const;
    void setLanguage(const QString& value);
    QString libraryView() const;
    void setLibraryView(const QString& value);
    QString librarySort() const;
    void setLibrarySort(const QString& value);
    bool reduceMotion() const;
    void setReduceMotion(bool value);
    bool scanOnStart() const;
    void setScanOnStart(bool value);
    QString pythonPath() const;
    QStringList folders() const;
    QVariantMap sessionSettings() const;
    // false when the key or value is not accepted.
    Q_INVOKABLE bool setSessionSetting(const QString& key, const QVariant& value);
    Q_INVOKABLE void resetSessionSettings();

    Q_INVOKABLE void importUrls(const QList<QUrl>& urls);
    Q_INVOKABLE void importPaths(const QStringList& paths);
    Q_INVOKABLE void addFolder(const QUrl& folder);
    Q_INVOKABLE void removeFolder(const QString& folder);
    Q_INVOKABLE void rescan();
    Q_INVOKABLE void reidentify(const QString& id);
    Q_INVOKABLE void removeEntry(const QString& id);
    Q_INVOKABLE void setFavorite(const QString& id, bool favorite);
    Q_INVOKABLE void renameEntry(const QString& id, const QString& title);
    Q_INVOKABLE QVariantMap entry(const QString& id) const;
    // {target, installed, canInstall, needsLicense, canPrepare, canPlay, needsSetup, reason}. Id "vita:" is the
    // console without a game. reason explains the first disabled action (English).
    Q_INVOKABLE QVariantMap actions(const QString& id) const;
    Q_INVOKABLE bool selectGame(const QString& id);
    Q_INVOKABLE bool install(const QString& id, const QUrl& license = {});
    // First setup: installs the tools, converts the user's firmware files and creates a console, whatever is missing.
    // Files given while the tools are being installed follow afterwards.
    Q_INVOKABLE bool setup(const QList<QUrl>& files);
    bool setupPaths(const QStringList& files);
    // One more virtual console of a model of session.py: "pch-1000", "pch-2000" or "vte-1000".
    Q_INVOKABLE bool createConsole(const QString& model);
    Q_INVOKABLE bool prepare(const QString& id);
    Q_INVOKABLE bool play(const QString& id);
    Q_INVOKABLE void stopJob();
    Q_INVOKABLE void dismissJob();
    Q_INVOKABLE bool exportSave(const QString& name, const QUrl& folder);
    Q_INVOKABLE void checkSystem();
    Q_INVOKABLE void setPythonPath(const QUrl& file);
    Q_INVOKABLE void clearPythonPath();
    Q_INVOKABLE void openFolder(const QString& path) const;
    Q_INVOKABLE void openUrl(const QString& url) const;
    Q_INVOKABLE void openProjectFile(const QString& relative) const;
    Q_INVOKABLE void copyText(const QString& text) const;
    Q_INVOKABLE QString fileUrl(const QString& path) const;
    Q_INVOKABLE QString formatSize(double bytes) const;
    Q_INVOKABLE QString formatDate(double ms) const;
    Q_INVOKABLE QString formatDuration(double ms) const;

signals:
    void revisionChanged();
    void activityChanged();
    void savesChanged();
    void jobChanged();
    void settingsChanged();
    void entryRemoved(const QString& id);
    // level: info | success | warning | error. Texts are English; the UI translates.
    void notify(const QString& level, const QString& title, const QString& message, const QString& arg);

private:
    void changed();
    void save_library();
    void save_settings();
    void set_setting(const QString& key, const QJsonValue& value);
    void scan(const QStringList& paths, bool announce);
    QStringList scan_roots() const;
    void add_files(const QStringList& files, const QStringList& rejected, bool announce);
    void refresh_files();
    void queue_probe(const QStringList& ids);
    void pump_probes();
    void on_probe_line(const QString& line);
    void finish_probe_batch(const QStringList& batch, const QString& failure);
    // Runs a short read-only CLI command; `done` gets its JSON answer, or the last error line.
    QProcess* query(const QStringList& arguments, int timeout_ms, std::function<void(const QByteArray&, const QString&)> done);
    void start_cli(QProcess& process, const QStringList& arguments);
    void request_status();
    void apply_status();
    void refresh_saves();
    QString target_of(const QString& id) const;
    bool start_job(const QString& id, const QString& mode, const QString& license = {});
    void run_job(const QString& id, const QString& title, const QString& mode, const QStringList& arguments);
    void on_job_output();
    void on_job_finished(int code, QProcess::ExitStatus status);
    void kill_tree(bool force);
    bool session_open() const { return job_mode_ == QLatin1String("play") && !job_renderer_.isEmpty(); }
    int stop_waited_ = 0;
    void begin_job(const QString& id, const QString& title, const QString& mode, const QString& stage);
    void end_python(const QString& failure);
    void install_missing_tools();
    QString data_file(const QString& name) const;

    QString root_;
    QString data_dir_;
    QString python_override_;
    QJsonObject settings_;
    EntryListModel model_;
    std::unique_ptr<EntryFilterModel> games_;
    std::unique_ptr<EntryFilterModel> recent_;
    QThreadPool pool_;
    QTimer save_timer_;
    bool loaded_{};
    bool readonly_{};
    bool automated_{};
    int revision_{};
    int scans_{};
    // Identification queue: one process at a time, in batches of paths.
    QStringList probe_queue_;
    QSet<QString> probe_pending_; // entry ids queued or in flight
    QSet<QString> transient_;     // explicitly imported files: dropped again if unrecognized
    QPointer<QProcess> probe_;
    QByteArray probe_buffer_;
    // System
    Python python_;
    bool finding_python_{};
    bool installing_python_{};
    std::atomic_bool cancel_python_{};
    bool tools_requested_{}; // the missing tools were already installed, or refused, in this run
    QStringList setup_queue_;
    QPointer<QProcess> status_query_;
    bool status_again_{};
    QVariantMap system_;
    QPointer<QProcess> saves_query_;
    QVariantList saves_;
    // Job
    QPointer<QProcess> process_;
    QByteArray job_buffer_;
    bool job_visible_{};
    bool job_stopping_{};
    QString job_entry_, job_title_, job_mode_, job_state_, job_stage_, job_message_, job_error_, job_renderer_;
    double job_progress_{-1};
    qint64 job_started_{}, job_finished_{};
    QTimer kill_timer_;
    LogModel log_;
};
} // namespace nl
