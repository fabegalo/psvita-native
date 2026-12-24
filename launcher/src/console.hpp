#pragma once
// What differs between consoles: content, session settings and how the project's CLI is
// invoked. Everything else in the launcher is console-neutral.
#include "entry.hpp"

#include <QJsonObject>
#include <QStringList>
#include <QVariantMap>

namespace nl::console {
QVariantMap brand();
QStringList scan_suffixes();   // lower case, without the dot
QStringList default_folders(); // relative to the project root, scanned when present
QStringList file_filters();    // file dialog filters (English; the UI translates them)
// Files of a folder scan that are library entries: packages, homebrew and the param.sfo of installed games.
QStringList select_files(const QStringList& files);
QString default_title(const QString& path); // before a file is identified

// Session settings ("session" object): defaults and accepted values.
QVariantMap session_settings(const QJsonObject& settings);
bool session_setting_valid(const QString& key, const QVariant& value);

// scripts/session.py arguments. mode: install | prepare | play; entry: null for the console without a game.
QStringList command(const Entry* entry, const QString& mode, const QJsonObject& settings, const QString& license = {});
// Progress label for one line of CLI output, or empty to keep the current one.
QString stage(const QString& line);
} // namespace nl::console
