// The original Shell with one installed game, and direct homebrew: both through scripts/session.py.
#include "console.hpp"

#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>


namespace nl::console {
QVariantMap brand() {
    return {{QStringLiteral("name"), QStringLiteral("psvita-native")},
            {QStringLiteral("system"), QStringLiteral("PlayStation Vita")},
            {QStringLiteral("emptyHint"),
             QStringLiteral("Add a game package (.pkg) with its license (work.bin), or a homebrew (.self), that you own. "
                            "Drag and drop works too.")},
            {QStringLiteral("repository"), QStringLiteral("https://github.com/fabegalo/psvita-native")},
            {QStringLiteral("bannerAspect"), 1672.0 / 941.0}};
}

QStringList scan_suffixes() { return {QStringLiteral("pkg"), QStringLiteral("sfo"), QStringLiteral("self")}; }
QStringList default_folders() { return {QStringLiteral("content/games"), QStringLiteral("content/homebrew")}; }
QStringList file_filters() {
    return {QStringLiteral("PS Vita packages and homebrew (*.pkg *.self *.velf *.elf)"), QStringLiteral("All files (*)")};
}

QStringList select_files(const QStringList& files) {
    const auto game = [](const QFileInfo& info) {
        return info.fileName().compare(QLatin1String("param.sfo"), Qt::CaseInsensitive) == 0 && info.dir().dirName() == QLatin1String("sce_sys");
    };
    QStringList roots, result;
    for (const auto& path : files)
        if (const QFileInfo info(path); game(info)) roots << QFileInfo(info.path()).path() + QLatin1Char('/');
    for (const auto& path : files) {
        const QFileInfo info(path);
        if (info.suffix().compare(QLatin1String("sfo"), Qt::CaseInsensitive) == 0) {
            if (game(info)) result << path;
            continue;
        }
        // Modules inside a game belong to it.
        bool inside = false;
        for (const auto& root : roots) inside = inside || path.startsWith(root);
        if (!inside) result << path;
    }
    return result;
}

QString default_title(const QString& path) {
    const QFileInfo info(path);
    return info.fileName().compare(QLatin1String("param.sfo"), Qt::CaseInsensitive) == 0 ? QFileInfo(QFileInfo(info.path()).path()).fileName()
                                                                                       : info.completeBaseName();
}

QVariantMap session_settings(const QJsonObject& settings) {
    // console: a folder of .local/consoles, or empty for the one whose memory card has the game.
    QVariantMap result{{QStringLiteral("renderer"), QStringLiteral("auto")}, {QStringLiteral("console"), QString()}};
    const auto saved = settings.value(QStringLiteral("session")).toObject().toVariantMap();
    for (auto it = saved.cbegin(); it != saved.cend(); ++it)
        if (session_setting_valid(it.key(), it.value())) result.insert(it.key(), it.value());
    return result;
}

bool session_setting_valid(const QString& key, const QVariant& value) {
    static const QRegularExpression folder(QStringLiteral("^[A-Za-z0-9._-]{0,64}$"));
    const QString text = value.toString();
    if (key == QLatin1String("renderer"))
        return text == QLatin1String("auto") || text == QLatin1String("vulkan") || text == QLatin1String("software");
    return key == QLatin1String("console") && folder.match(text).hasMatch();
}

QStringList command(const Entry* entry, const QString& mode, const QJsonObject& settings, const QString& license) {
    const auto session = session_settings(settings);
    QStringList arguments{mode};
    if (entry) arguments << (mode == QLatin1String("install") ? entry->path : entry->target());
    if (!license.isEmpty()) arguments << QStringLiteral("--license") << license;
    if (const auto console = session.value(QStringLiteral("console")).toString(); !console.isEmpty())
        arguments << QStringLiteral("--console") << console;
    if (mode == QLatin1String("play")) arguments << QStringLiteral("--renderer") << session.value(QStringLiteral("renderer")).toString();
    return arguments;
}

// The CLI announces each step as "Stage: <name>"; compiling prints "[n/m]" and a session its renderer once it runs.
QString stage(const QString& line) {
    if (line.startsWith(QLatin1String("Stage: "))) return line.mid(7).trimmed();
    if (line.startsWith(QLatin1String("GXP images: "))) return QStringLiteral("Finding the native code");
    if (line.startsWith(QLatin1Char('[')) && line.endsWith(QLatin1String("native objects"))) return QStringLiteral("Compiling the native code");
    if (line.startsWith(QLatin1String("Verified native object reuse"))) return QStringLiteral("Linking the native program");
    if (line.startsWith(QLatin1String("renderer="))) return QStringLiteral("Running");
    return {};
}
} // namespace nl::console
