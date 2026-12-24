#include "entry_model.hpp"

#include <algorithm>

namespace nl {
QVariant EntryListModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() >= entries_.size()) return {};
    const Entry& e = entries_[index.row()];
    switch (role) {
    case IdRole: return e.id;
    case PathRole: return e.path;
    case KindRole: return e.kind;
    case SystemRole: return e.system;
    case Qt::DisplayRole:
    case TitleRole: return e.displayTitle();
    case HeaderTitleRole: return e.headerTitle;
    case RegionRole: return e.region;
    case StatusRole: return e.libraryStatus();
    case ReasonCodeRole: return e.reasonCode;
    case ReasonArgRole: return e.reasonArg;
    case ErrorRole: return e.error;
    case CoverRole: return e.cover;
    case BadgesRole: return e.badges;
    case FavoriteRole: return e.favorite;
    case AddedRole: return e.added;
    case LastPlayedRole: return e.lastPlayed;
    case PreparedAtRole: return e.preparedAt;
    case PlayCountRole: return e.playCount;
    case LastResultRole: return e.lastResult;
    case SizeRole: return e.size;
    }
    return {};
}

QHash<int, QByteArray> EntryListModel::roleNames() const {
    return {{IdRole, "entryId"},       {PathRole, "path"},           {KindRole, "kind"},
            {SystemRole, "system"},       {TitleRole, "title"},
            {HeaderTitleRole, "headerTitle"}, {RegionRole, "region"}, {StatusRole, "status"},
            {ReasonCodeRole, "reasonCode"}, {ReasonArgRole, "reasonArg"}, {ErrorRole, "error"},
            {CoverRole, "cover"},      {BadgesRole, "badges"},       {FavoriteRole, "favorite"},
            {AddedRole, "added"},      {LastPlayedRole, "lastPlayed"}, {PreparedAtRole, "preparedAt"},
            {PlayCountRole, "playCount"}, {LastResultRole, "lastResult"}, {SizeRole, "size"}};
}

const Entry* EntryListModel::find(const QString& id) const {
    for (const auto& e : entries_)
        if (e.id == id) return &e;
    return nullptr;
}

void EntryListModel::reset(QVector<Entry> entries) {
    beginResetModel();
    entries_ = std::move(entries);
    endResetModel();
}

void EntryListModel::upsert(const Entry& entry) {
    for (int i = 0; i < entries_.size(); ++i)
        if (entries_[i].id == entry.id) {
            entries_[i] = entry;
            emit dataChanged(index(i), index(i));
            return;
        }
    beginInsertRows({}, entries_.size(), entries_.size());
    entries_.push_back(entry);
    endInsertRows();
}

bool EntryListModel::remove(const QString& id) {
    for (int i = 0; i < entries_.size(); ++i)
        if (entries_[i].id == id) {
            beginRemoveRows({}, i, i);
            entries_.removeAt(i);
            endRemoveRows();
            return true;
        }
    return false;
}

EntryFilterModel::EntryFilterModel(EntryListModel* source, QObject* parent) : QSortFilterProxyModel(parent) {
    setSourceModel(source);
    setDynamicSortFilter(true);
    sort(0);
    const auto notify = [this] { emit countChanged(); };
    connect(this, &QAbstractItemModel::rowsInserted, this, notify);
    connect(this, &QAbstractItemModel::rowsRemoved, this, notify);
    connect(this, &QAbstractItemModel::modelReset, this, notify);
    connect(this, &QAbstractItemModel::layoutChanged, this, notify);
}

void EntryFilterModel::refresh() {
    invalidate();
    emit changed();
    emit countChanged();
}
void EntryFilterModel::setKind(const QString& v) { if (v != kind_) { kind_ = v; refresh(); } }
void EntryFilterModel::setFilter(const QString& v) { if (v != filter_) { filter_ = v; refresh(); } }
void EntryFilterModel::setSearch(const QString& v) { if (v != search_) { search_ = v; refresh(); } }
void EntryFilterModel::setSortMode(const QString& v) { if (v != sort_) { sort_ = v; refresh(); } }
void EntryFilterModel::setLimit(int v) { if (v != limit_) { limit_ = v; refresh(); } }
void EntryFilterModel::setPlayedOnly(bool v) { if (v != played_only_) { played_only_ = v; refresh(); } }

int EntryFilterModel::rowCount(const QModelIndex& parent) const {
    const int rows = QSortFilterProxyModel::rowCount(parent);
    return limit_ > 0 ? std::min(rows, limit_) : rows;
}

QString EntryFilterModel::idAt(int row) const {
    if (row < 0 || row >= rowCount()) return {};
    return data(index(row, 0), EntryListModel::IdRole).toString();
}

int EntryFilterModel::indexOf(const QString& id) const {
    for (int row = 0; row < rowCount(); ++row)
        if (idAt(row) == id) return row;
    return -1;
}

bool EntryFilterModel::filterAcceptsRow(int row, const QModelIndex& parent) const {
    const auto index = sourceModel()->index(row, 0, parent);
    const auto value = [&](int role) { return index.data(role); };
    if (value(EntryListModel::KindRole).toString() != kind_) return false;
    if (played_only_ && value(EntryListModel::LastPlayedRole).toLongLong() == 0) return false;
    const QString status = value(EntryListModel::StatusRole).toString();
    const bool available = status == QLatin1String("ready");
    if (filter_ == QLatin1String("ready") && !available) return false;
    if (filter_ == QLatin1String("favorites") && !value(EntryListModel::FavoriteRole).toBool()) return false;
    if (filter_ == QLatin1String("attention") && (available || status == QLatin1String("pending")))
        return false;
    if (!search_.isEmpty()) {
        const QString haystack = value(EntryListModel::TitleRole).toString() + QLatin1Char(' ') +
                                 value(EntryListModel::HeaderTitleRole).toString() + QLatin1Char(' ') +
                                 value(EntryListModel::PathRole).toString() + QLatin1Char(' ') +
                                 value(EntryListModel::BadgesRole).toStringList().join(QLatin1Char(' '));
        for (const auto& word : search_.split(QLatin1Char(' '), Qt::SkipEmptyParts))
            if (!haystack.contains(word, Qt::CaseInsensitive)) return false;
    }
    return true;
}

bool EntryFilterModel::lessThan(const QModelIndex& left, const QModelIndex& right) const {
    const auto number = [](const QModelIndex& i, int role) { return i.data(role).toLongLong(); };
    if (sort_ == QLatin1String("recent")) {
        // Milliseconds since the epoch: the last session, or the import for unplayed entries.
        const auto a = std::max(number(left, EntryListModel::LastPlayedRole), number(left, EntryListModel::AddedRole));
        const auto b = std::max(number(right, EntryListModel::LastPlayedRole), number(right, EntryListModel::AddedRole));
        if (a != b) return a > b;
    } else if (sort_ == QLatin1String("added")) {
        const auto a = number(left, EntryListModel::AddedRole), b = number(right, EntryListModel::AddedRole);
        if (a != b) return a > b;
    }
    return QString::localeAwareCompare(left.data(EntryListModel::TitleRole).toString(),
                                       right.data(EntryListModel::TitleRole).toString()) < 0;
}
} // namespace nl
