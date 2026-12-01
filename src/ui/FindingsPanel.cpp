#include "ui/FindingsPanel.h"

#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

namespace agp {

FindingsPanel::FindingsPanel(QWidget *parent)
    : QWidget(parent), coverage_(new QLabel), findings_(new QListWidget), description_(new QLabel),
      evidence_(new QListWidget), show_(new QPushButton(tr("Çerçeveyi göster")))
{
    setMinimumWidth(220);
    auto *layout = new QVBoxLayout(this);
    for (auto *label : {coverage_, description_}) {
        label->setWordWrap(true);
        label->setTextFormat(Qt::PlainText);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    }
    findings_->setObjectName(QStringLiteral("findingList"));
    findings_->setAccessibleName(tr("Bulgular"));
    evidence_->setObjectName(QStringLiteral("evidenceList"));
    evidence_->setAccessibleName(tr("Kanıt çerçeveleri"));
    show_->setObjectName(QStringLiteral("showEvidence"));
    layout->addWidget(coverage_);
    layout->addWidget(findings_, 1);
    layout->addWidget(description_);
    layout->addWidget(evidence_, 1);
    layout->addWidget(show_);
    connect(findings_, &QListWidget::currentRowChanged, this, &FindingsPanel::showFinding);
    connect(evidence_, &QListWidget::currentRowChanged, this, [this](int row) { show_->setEnabled(row >= 0); });
    connect(evidence_, &QListWidget::itemActivated, this, &FindingsPanel::showEvidence);
    connect(show_, &QPushButton::clicked, this, &FindingsPanel::showEvidence);
    setReport({}, {}, false);
}

void FindingsPanel::setReport(const Findings &report, TimeRange interval, bool available)
{
    findings_->clear();
    report_ = report;
    interval_ = interval;
    if (available) {
        switch (report_.dnsCoverage) {
        case DnsCoverage::Complete:
            coverage_->setText(tr("DNS: %1 yanıtsız sorgu gözlemi.").arg(report_.dns.size()));
            break;
        case DnsCoverage::Incomplete:
            coverage_->setText(tr("Kayıt eksik. DNS yanıtlarının yokluğu değerlendirilemedi."));
            break;
        case DnsCoverage::Ambiguous:
            coverage_->setText(tr("Bazı DNS iletileri güvenle eşleştirilemedi. Yanıtsız sorgu değerlendirmesi atlandı."));
            break;
        case DnsCoverage::Limit:
            coverage_->setText(tr("DNS takip sınırı (%1 sorgu) aşıldı. Yanıtsız sorgu değerlendirmesi atlandı.")
                                   .arg(Rules::PendingLimit));
            break;
        }
        if (report_.tcp.isEmpty())
            coverage_->setText(coverage_->text() + tr("\nTCP yeniden iletimi işaretlenmedi."));
        for (const auto &dns : report_.dns)
            findings_->addItem(tr("DNS yanıtı gözlenmedi · #%1").arg(dns.query.frame));
        for (const auto &tcp : report_.tcp) {
            findings_->addItem(tcp.stream ? tr("TCP yeniden iletimi · akış %1").arg(*tcp.stream)
                                          : tr("TCP yeniden iletimi · diğer akışlar"));
        }
    } else {
        coverage_->setText(tr("Bulgular, dosya okuması veya kayıt tamamlanınca görünür."));
    }
    const bool hasFindings = findings_->count() > 0;
    findings_->setVisible(hasFindings);
    if (hasFindings)
        findings_->setCurrentRow(0);
    else
        showFinding(-1);
}

void FindingsPanel::showFinding(int row)
{
    evidence_->clear();
    description_->setVisible(row >= 0);
    evidence_->setVisible(row >= 0);
    show_->setVisible(row >= 0);
    show_->setEnabled(false);
    if (row < 0)
        return;
    QList<Evidence> frames;
    if (row < report_.dns.size()) {
        const auto &dns = report_.dns.at(row);
        auto text = tr("%1\n%2 sorgu denemesi. Bu yakalama aralığında sorguya karşılık bir DNS yanıtı gözlenmedi. "
                       "Yanıt kayıt aralığının dışında kalmış olabilir.").arg(dns.description).arg(dns.attempts);
        if (interval_.valid)
            text += tr("\n\nİncelenen aralık\n%1 – %2").arg(timeLabel(interval_.first), timeLabel(interval_.last));
        description_->setText(text);
        frames.append(dns.query);
    } else {
        const auto &tcp = report_.tcp.at(row - report_.dns.size());
        description_->setText(tr("AğPusula %1 TCP bölümünde yeniden iletim gözledi. "
                                 "Bu gözlem, yeniden iletimin nedenini belirlemez. %2 kanıt çerçevesi gösteriliyor.")
                                  .arg(tcp.count).arg(tcp.frames.size()));
        frames = tcp.frames;
    }
    for (const auto &frame : frames) {
        const auto time = frame.time ? timeLabel(*frame.time) : QStringLiteral("—");
        auto *item = new QListWidgetItem(tr("#%1 · %2").arg(frame.frame).arg(time), evidence_);
        item->setData(Qt::UserRole, QVariant::fromValue(frame.frame));
    }
    evidence_->setCurrentRow(0);
}

void FindingsPanel::showEvidence()
{
    if (const auto *item = evidence_->currentItem())
        emit evidenceRequested(item->data(Qt::UserRole).toULongLong());
}

} // namespace agp
