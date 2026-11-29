#pragma once

#include "analysis/Decoder.h"

#include <QWidget>

class QLabel;
class QListWidget;
class QPushButton;

namespace agp {

class FindingsPanel final : public QWidget {
    Q_OBJECT

public:
    explicit FindingsPanel(QWidget *parent = nullptr);
    void setReport(const Findings &report, TimeRange interval, bool available);

signals:
    void evidenceRequested(quint64 frame);

private:
    void showFinding(int row);
    void showEvidence();

    Findings report_;
    TimeRange interval_;
    QLabel *coverage_;
    QListWidget *findings_;
    QLabel *description_;
    QListWidget *evidence_;
    QPushButton *show_;
};

} // namespace agp
