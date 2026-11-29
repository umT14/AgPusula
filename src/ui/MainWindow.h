#pragma once

#include "session/Session.h"

#include <QMainWindow>
#include <QTemporaryDir>
#include <memory>

class QAction;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;
class QTabWidget;

namespace agp {

class PacketFilter;
class FindingsPanel;

class MainWindow final : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(Tools tools = Tools::discover(), QWidget *parent = nullptr);

    void openCapture(const QString &path);
    void openExample();
    bool exportVisible(const QString &path) const;

private:
    void chooseCapture();
    void chooseCsv();
    void refresh();
    void showSelectedPacket();
    void loadPrevious();
    void loadNext();
    void showEvidence(quint64 frame);
    bool selectEvidence(quint64 frame);

    Session *session_;
    PacketFilter *filter_;
    QTableView *table_;
    QComboBox *presets_;
    QComboBox *protocol_;
    QLineEdit *search_;
    QLabel *source_;
    QLabel *details_;
    FindingsPanel *findings_;
    QTabWidget *inspection_;
    QLabel *counters_;
    QPushButton *previous_;
    QPushButton *next_;
    QAction *cancel_;
    QAction *csv_;
    quint64 pendingEvidence_ = 0;
    std::unique_ptr<QTemporaryDir> example_;
};

} // namespace agp
