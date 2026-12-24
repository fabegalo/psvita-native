#pragma once
// One library entry: an installed game (its param.sfo), a package or a homebrew, referenced
// where it is. The launcher stores what scripts/session.py reported about it.
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

namespace nl {
struct Entry {
    QString id;          // stable: derived from the normalized path
    QString path;
    QString kind{QStringLiteral("game")}; // game | package (a package whose game is installed)
    QString system;      // vita | homebrew
    QString title;
    QString customTitle;
    QString headerTitle;
    QString region;
    QString status{QStringLiteral("pending")}; // pending | ready | package | unsupported | invalid | missing
    QString reasonCode;
    QString reasonArg;
    QString error;
    QString sha256;      // homebrew only: what its preparation is bound to
    QString cover;       // the game's own icon, or artwork beside the file
    QStringList badges;
    QVariantList details;
    bool favorite{};
    qint64 added{};
    qint64 lastPlayed{};
    qint64 preparedAt{};
    qint64 size{};
    qint64 modified{};
    int playCount{};
    QString lastResult;  // ok | failed | stopped

    [[nodiscard]] QString displayTitle() const { return customTitle.isEmpty() ? title : customTitle; }
    bool prepared{}; // from the last status report, never persisted
    [[nodiscard]] bool isInstalled() const { return system == QLatin1String("vita") && status == QLatin1String("ready") && kind == QLatin1String("game"); }
    [[nodiscard]] QString libraryStatus() const {
        return isInstalled() && !prepared ? QStringLiteral("unprepared") : status;
    }
    // What session.py prepares and starts: a title of the memory card, or a homebrew file.
    [[nodiscard]] QString target() const { return system == QLatin1String("vita") ? headerTitle : path; }
    [[nodiscard]] bool ready() const { return status == QLatin1String("ready"); }
    [[nodiscard]] QVariantMap toMap() const;
};

QString entry_id(const QString& path);
QString normalized_path(const QString& path);
QJsonObject to_json(const Entry& entry);
Entry entry_from_json(const QJsonObject& object);
// Applies one record of `session.py identify`. Keeps user data (favorite, title, history).
void apply_probe(Entry& entry, const QJsonObject& record);
// icon0.png of an installed game, or artwork with the same base name beside the file or in covers/.
QString find_cover(const QString& path);
} // namespace nl
