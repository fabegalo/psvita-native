#pragma once
// Bounded, append-only output of the current job (the newest lines are kept).
#include <QAbstractListModel>
#include <QStringList>

namespace nl {
class LogModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)
public:
    static constexpr int kLimit = 5000;
    explicit LogModel(QObject* parent = nullptr) : QAbstractListModel(parent) {}
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : lines_.size(); }
    QVariant data(const QModelIndex& index, int role) const override {
        if (!index.isValid() || index.row() >= lines_.size()) return {};
        return role == Qt::DisplayRole || role == Qt::UserRole ? QVariant(lines_[index.row()]) : QVariant();
    }
    QHash<int, QByteArray> roleNames() const override { return {{Qt::UserRole, "line"}}; }
    int count() const { return lines_.size(); }
    void append(const QString& line) {
        if (lines_.size() >= kLimit) {
            beginRemoveRows({}, 0, 499);
            lines_.erase(lines_.begin(), lines_.begin() + 500);
            endRemoveRows();
        }
        beginInsertRows({}, lines_.size(), lines_.size());
        lines_.push_back(line);
        endInsertRows();
        emit countChanged();
    }
    void clear() {
        beginResetModel();
        lines_.clear();
        endResetModel();
        emit countChanged();
    }
    Q_INVOKABLE QString text() const { return lines_.join(QLatin1Char('\n')); }

signals:
    void countChanged();

private:
    QStringList lines_;
};
} // namespace nl
