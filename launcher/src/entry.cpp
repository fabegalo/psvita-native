#include "entry.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QUrl>

namespace nl {
QString normalized_path(const QString& path) {
    QString clean = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
#ifdef Q_OS_WIN
    clean = clean.toLower();
#endif
    return clean;
}

QString entry_id(const QString& path) {
    return QString::fromLatin1(
        QCryptographicHash::hash(normalized_path(path).toUtf8(), QCryptographicHash::Sha1).toHex().left(16));
}

QString find_cover(const QString& path) {
    const QFileInfo info(path);
    const QDir dir = info.dir();
    if (info.fileName() == QLatin1String("param.sfo")) {
        const QString icon = dir.filePath(QStringLiteral("icon0.png"));
        return QFileInfo::exists(icon) ? QUrl::fromLocalFile(icon).toString() : QString();
    }
    static const QStringList suffixes{QStringLiteral("png"), QStringLiteral("jpg"), QStringLiteral("jpeg"),
                                      QStringLiteral("webp")};
    for (const auto& folder : {dir, QDir(dir.filePath(QStringLiteral("covers")))})
        for (const auto& suffix : suffixes) {
            const QString candidate = folder.filePath(info.completeBaseName() + QLatin1Char('.') + suffix);
            if (QFileInfo::exists(candidate)) return QUrl::fromLocalFile(candidate).toString();
        }
    return {};
}

QVariantMap Entry::toMap() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("path"), QDir::toNativeSeparators(path)},
        {QStringLiteral("location"), QDir::toNativeSeparators(isInstalled() ? QFileInfo(QFileInfo(path).path()).path() : path)},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("system"), system},
        {QStringLiteral("title"), displayTitle()},
        {QStringLiteral("headerTitle"), headerTitle},
        {QStringLiteral("region"), region},
        {QStringLiteral("status"), libraryStatus()},
        {QStringLiteral("prepared"), prepared},
        {QStringLiteral("reasonCode"), reasonCode},
        {QStringLiteral("reasonArg"), reasonArg},
        {QStringLiteral("error"), error},
        {QStringLiteral("sha256"), sha256},
        {QStringLiteral("cover"), cover},
        {QStringLiteral("badges"), badges},
        {QStringLiteral("details"), details},
        {QStringLiteral("favorite"), favorite},
        {QStringLiteral("added"), added},
        {QStringLiteral("lastPlayed"), lastPlayed},
        {QStringLiteral("preparedAt"), preparedAt},
        {QStringLiteral("size"), size},
        {QStringLiteral("playCount"), playCount},
        {QStringLiteral("lastResult"), lastResult},
    };
}

QJsonObject to_json(const Entry& e) {
    QJsonObject o{
        {QStringLiteral("path"), e.path},           {QStringLiteral("kind"), e.kind},
        {QStringLiteral("system"), e.system},
        {QStringLiteral("title"), e.title},         {QStringLiteral("headerTitle"), e.headerTitle},
        {QStringLiteral("region"), e.region},       {QStringLiteral("status"), e.status},
        {QStringLiteral("reasonCode"), e.reasonCode}, {QStringLiteral("reasonArg"), e.reasonArg},
        {QStringLiteral("error"), e.error},         {QStringLiteral("sha256"), e.sha256},
        {QStringLiteral("badges"), QJsonArray::fromStringList(e.badges)},
        {QStringLiteral("details"), QJsonArray::fromVariantList(e.details)},
        {QStringLiteral("favorite"), e.favorite},   {QStringLiteral("added"), e.added},
        {QStringLiteral("lastPlayed"), e.lastPlayed}, {QStringLiteral("preparedAt"), e.preparedAt},
        {QStringLiteral("size"), e.size},           {QStringLiteral("modified"), e.modified},
        {QStringLiteral("playCount"), e.playCount}, {QStringLiteral("lastResult"), e.lastResult},
    };
    if (!e.customTitle.isEmpty()) o.insert(QStringLiteral("customTitle"), e.customTitle);
    return o;
}

Entry entry_from_json(const QJsonObject& o) {
    Entry e;
    e.path = o.value(QStringLiteral("path")).toString();
    e.id = entry_id(e.path);
    e.kind = o.value(QStringLiteral("kind")).toString(QStringLiteral("game"));
    e.system = o.value(QStringLiteral("system")).toString();
    e.title = o.value(QStringLiteral("title")).toString();
    e.customTitle = o.value(QStringLiteral("customTitle")).toString();
    e.headerTitle = o.value(QStringLiteral("headerTitle")).toString();
    e.region = o.value(QStringLiteral("region")).toString();
    e.status = o.value(QStringLiteral("status")).toString(QStringLiteral("pending"));
    e.reasonCode = o.value(QStringLiteral("reasonCode")).toString();
    e.reasonArg = o.value(QStringLiteral("reasonArg")).toString();
    e.error = o.value(QStringLiteral("error")).toString();
    e.sha256 = o.value(QStringLiteral("sha256")).toString();
    for (const auto& badge : o.value(QStringLiteral("badges")).toArray()) e.badges << badge.toString();
    e.details = o.value(QStringLiteral("details")).toArray().toVariantList();
    e.favorite = o.value(QStringLiteral("favorite")).toBool();
    e.added = o.value(QStringLiteral("added")).toInteger();
    e.lastPlayed = o.value(QStringLiteral("lastPlayed")).toInteger();
    e.preparedAt = o.value(QStringLiteral("preparedAt")).toInteger();
    e.size = o.value(QStringLiteral("size")).toInteger();
    e.modified = o.value(QStringLiteral("modified")).toInteger();
    e.playCount = o.value(QStringLiteral("playCount")).toInt();
    e.lastResult = o.value(QStringLiteral("lastResult")).toString();
    if (e.title.isEmpty()) e.title = QFileInfo(e.path).completeBaseName();
    return e;
}

void apply_probe(Entry& e, const QJsonObject& r) {
    e.badges.clear();
    e.details.clear();
    e.reasonCode.clear();
    e.reasonArg.clear();
    e.error.clear();
    if (!r.value(QStringLiteral("ok")).toBool()) {
        e.status = QStringLiteral("invalid");
        e.error = r.value(QStringLiteral("error")).toString();
        if (e.title.isEmpty()) e.title = QFileInfo(e.path).completeBaseName();
        return;
    }
    e.kind = r.value(QStringLiteral("kind")).toString(QStringLiteral("game"));
    e.system = r.value(QStringLiteral("system")).toString();
    e.title = r.value(QStringLiteral("title")).toString(QFileInfo(e.path).completeBaseName());
    e.headerTitle = r.value(QStringLiteral("headerTitle")).toString();
    e.region = r.value(QStringLiteral("region")).toString();
    e.status = r.value(QStringLiteral("status")).toString(QStringLiteral("ready"));
    e.sha256 = r.value(QStringLiteral("sha256")).toString();
    const auto reason = r.value(QStringLiteral("reason")).toObject();
    e.reasonCode = reason.value(QStringLiteral("code")).toString();
    e.reasonArg = reason.value(QStringLiteral("arg")).toString();
    for (const auto& badge : r.value(QStringLiteral("badges")).toArray()) e.badges << badge.toString();
    e.details = r.value(QStringLiteral("details")).toArray().toVariantList();
}
} // namespace nl
