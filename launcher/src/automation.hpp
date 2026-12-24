#pragma once
// Scripted runs of the real window for tests and visual validation: import
// files, wait for identification, visit every page (optionally capturing each
// to PNG), then check what was persisted. CTest runs it on the offscreen platform.
#include <QObject>
#include <QStringList>

#include <functional>

class QQmlApplicationEngine;

namespace nl {
class Launcher;

// Qt messages go to stderr (a WIN32 GUI process has no console otherwise) and
// any warning raised by QML code fails the run.
void install_automation_message_handler();

struct AutomationOptions {
    QStringList imports;
    QString screenshot_dir;
    QString job_id;     // optional entry id or product code to prepare or play after the UI checks
    QString job_mode;   // prepare | play
    int job_seconds{};  // close a play job from the launcher after this long; 0 waits for it to end
    int expect_entries{-1};
    int expect_ready{-1};
};

class Automation : public QObject {
    Q_OBJECT
public:
    Automation(Launcher& launcher, QQmlApplicationEngine& engine, AutomationOptions options, QObject* parent = nullptr);
    void start();

private:
    void step();
    void check_backend();
    void wait_idle(const std::function<void()>& next, int timeout_ms = 120000);
    void capture(const QString& name);
    void run_job();
    void fail(const QString& message);
    void finish();

    Launcher& launcher_;
    QQmlApplicationEngine& engine_;
    AutomationOptions options_;
    QStringList pages_;
    int failures_{};
};
} // namespace nl
