#pragma once

#include "session/Session.h"

#include <QMainWindow>

class QAction;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;

namespace agp {

class PacketFilter;

class MainWindow final : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(Tools tools = Tools::discover(), QWidget *parent = nullptr);

    void openCapture(const QString &path);
    bool exportVisible(const QString &path) const;

private:
    void chooseCapture();
    void chooseCsv();
    void refresh();
    void showSelectedPacket();
    void loadPrevious();
    void loadNext();

    Session *session_;
    PacketFilter *filter_;
    QTableView *table_;
    QComboBox *presets_;
    QComboBox *protocol_;
    QLineEdit *search_;
    QLabel *source_;
    QLabel *details_;
    QLabel *counters_;
    QPushButton *previous_;
    QPushButton *next_;
    QAction *cancel_;
    QAction *csv_;
};

} // namespace agp
