#pragma once
// List model over the library and the filtered/sorted views QML binds to.
#include "entry.hpp"

#include <QAbstractListModel>
#include <QSortFilterProxyModel>
#include <QVector>

namespace nl {
class EntryListModel : public QAbstractListModel {
    Q_OBJECT
public:
    enum Role {
        IdRole = Qt::UserRole + 1, PathRole, KindRole, SystemRole, TitleRole, HeaderTitleRole,
        RegionRole, StatusRole, ReasonCodeRole, ReasonArgRole, ErrorRole, CoverRole, BadgesRole, FavoriteRole,
        AddedRole, LastPlayedRole, PreparedAtRole, PlayCountRole, LastResultRole, SizeRole
    };
    explicit EntryListModel(QObject* parent = nullptr) : QAbstractListModel(parent) {}
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : entries_.size(); }
    QVariant data(const QModelIndex& index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    const QVector<Entry>& entries() const { return entries_; }
    const Entry* find(const QString& id) const;
    void reset(QVector<Entry> entries);
    void upsert(const Entry& entry);
    bool remove(const QString& id);

private:
    QVector<Entry> entries_;
};

class EntryFilterModel : public QSortFilterProxyModel {
    Q_OBJECT
    Q_PROPERTY(QString kind READ kind WRITE setKind NOTIFY changed)
    Q_PROPERTY(QString filter READ filter WRITE setFilter NOTIFY changed)   // all | ready | favorites | attention
    Q_PROPERTY(QString search READ search WRITE setSearch NOTIFY changed)
    Q_PROPERTY(QString sortMode READ sortMode WRITE setSortMode NOTIFY changed) // title | recent | added
    Q_PROPERTY(int limit READ limit WRITE setLimit NOTIFY changed)
    Q_PROPERTY(bool playedOnly READ playedOnly WRITE setPlayedOnly NOTIFY changed)
    Q_PROPERTY(int count READ count NOTIFY countChanged)
public:
    explicit EntryFilterModel(EntryListModel* source, QObject* parent = nullptr);
    QString kind() const { return kind_; }
    void setKind(const QString& value);
    QString filter() const { return filter_; }
    void setFilter(const QString& value);
    QString search() const { return search_; }
    void setSearch(const QString& value);
    QString sortMode() const { return sort_; }
    void setSortMode(const QString& value);
    int limit() const { return limit_; }
    void setLimit(int value);
    bool playedOnly() const { return played_only_; }
    void setPlayedOnly(bool value);
    int count() const { return rowCount(); }
    int rowCount(const QModelIndex& parent = {}) const override;
    Q_INVOKABLE QString idAt(int row) const;
    Q_INVOKABLE int indexOf(const QString& id) const;

signals:
    void changed();
    void countChanged();

protected:
    bool filterAcceptsRow(int row, const QModelIndex& parent) const override;
    bool lessThan(const QModelIndex& left, const QModelIndex& right) const override;

private:
    void refresh();
    QString kind_{QStringLiteral("game")};
    QString filter_{QStringLiteral("all")};
    QString search_;
    QString sort_{QStringLiteral("title")};
    int limit_{};
    bool played_only_{};
};
} // namespace nl
