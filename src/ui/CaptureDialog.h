#pragma once

#include "capture/Capture.h"

#include <QDialog>

class QComboBox;
class QLabel;
class QPushButton;

namespace agp {

class Session;

class CaptureDialog final : public QDialog {
    Q_OBJECT

public:
    explicit CaptureDialog(Session *session, QWidget *parent = nullptr);
    void showSetup();

signals:
    void startRequested(const QString &interface);

private:
    void receiveInterfaces(const QList<Interface> &interfaces, CaptureError error, const QString &diagnostic);
    void refresh();

    Session *session_;
    QList<Interface> interfaces_;
    QComboBox *devices_;
    QLabel *description_;
    QLabel *status_;
    QPushButton *start_;
    QPushButton *stop_;
    QString listingStatus_;
};

} // namespace agp
