#include "ui/CaptureDialog.h"

#include "session/Session.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>

namespace agp {

CaptureDialog::CaptureDialog(Session *session, QWidget *parent)
    : QDialog(parent), session_(session), devices_(new QComboBox), description_(new QLabel),
      status_(new QLabel), start_(new QPushButton(tr("Başlat"))), stop_(new QPushButton(tr("Durdur")))
{
    setWindowTitle(tr("Canlı yakalama"));
    setModal(false);
    setMinimumWidth(425);
    devices_->setObjectName(QStringLiteral("captureInterfaces"));
    auto *label = new QLabel(tr("Yakalama arayüzü"));
    label->setBuddy(devices_);
    const auto permission = new QLabel(tr("Yakalama izni arayüz açılırken kontrol edilir. %1").arg(permissionHelp()));
    for (auto *widget : {description_, permission, status_}) {
        widget->setWordWrap(true);
        widget->setTextFormat(Qt::PlainText);
    }
    auto *close = new QPushButton(tr("Kapat"));
    auto *buttons = new QHBoxLayout;
    buttons->addStretch();
    buttons->addWidget(start_);
    buttons->addWidget(stop_);
    buttons->addWidget(close);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(18, 18, 18, 16);
    layout->addWidget(label);
    layout->addWidget(devices_);
    layout->addWidget(description_);
    layout->addWidget(permission);
    layout->addWidget(status_);
    layout->addLayout(buttons);
    setTabOrder(devices_, start_);
    setTabOrder(start_, stop_);
    setTabOrder(stop_, close);
    connect(devices_, &QComboBox::currentIndexChanged, this, &CaptureDialog::refresh);
    connect(start_, &QPushButton::clicked, this, [this] {
        if (const auto index = devices_->currentIndex(); index >= 0)
            emit startRequested(interfaces_.at(index).id);
    });
    connect(stop_, &QPushButton::clicked, session_, &Session::stopCapture);
    connect(close, &QPushButton::clicked, this, &QDialog::close);
    connect(session_, &Session::interfacesReady, this, &CaptureDialog::receiveInterfaces);
    connect(session_, &Session::changed, this, &CaptureDialog::refresh);
    refresh();
}

void CaptureDialog::showSetup()
{
    if (!isVisible() && !session_->isRecording()) {
        listingStatus_ = tr("Yerel arayüzler aranıyor…");
        devices_->clear();
        session_->listInterfaces();
    }
    refresh();
    show();
    raise();
    activateWindow();
}

void CaptureDialog::receiveInterfaces(const QList<Interface> &interfaces, CaptureError error, const QString &diagnostic)
{
    const QSignalBlocker blocker(devices_);
    devices_->clear();
    interfaces_ = interfaces;
    for (const auto &interface : interfaces_) {
        auto name = interface.loopback ? tr("Yerel geri döngü") : interface.name;
        devices_->addItem(name.isEmpty() || name == interface.id ? interface.id
            : tr("%1 (%2)").arg(name, interface.id));
    }
    if (error == CaptureError::None)
        listingStatus_ = interfaces_.isEmpty() ? tr("Listelenecek yerel arayüz bulunamadı.") : QString{};
    else if (error == CaptureError::Permission)
        listingStatus_ = tr("Arayüzler listelenemedi. %1").arg(permissionHelp());
    else if (error == CaptureError::MissingTool)
        listingStatus_ = tr("Uygulamanın yanında ağ yakalama yardımcısı bulunamadı.");
    else if (error == CaptureError::HelperLaunch)
        listingStatus_ = tr("Yakalama yardımcısı çalıştırılamadı. %1").arg(permissionHelp());
    else if (error == CaptureError::BackendUnavailable)
        listingStatus_ = tr("Canlı yakalama sürücüsü yüklenemedi. Npcap kurulumunu kontrol edin.");
    else
        listingStatus_ = tr("Yerel arayüz listesi okunamadı.");
    if (error != CaptureError::None && !diagnostic.isEmpty())
        listingStatus_ += QLatin1Char('\n') + diagnostic;
    refresh();
}

void CaptureDialog::refresh()
{
    const bool busy = session_->isRecording() || session_->state() == Session::State::Saving;
    const auto index = devices_->currentIndex();
    devices_->setEnabled(!busy && index >= 0);
    start_->setEnabled(!busy && index >= 0);
    stop_->setEnabled(session_->state() == Session::State::Starting || session_->state() == Session::State::Capturing);
    if (index >= 0) {
        const auto &interface = interfaces_.at(index);
        auto text = interface.loopback ? tr("Bu arayüz bilgisayarın kendi içindeki bağlantıları görür.")
                                       : tr("Yakalama aygıtı %1.").arg(interface.id);
        if (!interface.addresses.isEmpty())
            text += tr("\nIP adresleri %1").arg(interface.addresses.join(QStringLiteral(", ")));
        description_->setText(text);
    } else {
        description_->clear();
    }
    const auto &tools = session_->tools();
    if (session_->isRecording() || (listingStatus_.isEmpty() && session_->captureError() != CaptureError::None)) {
        auto text = session_->status();
        const auto retention = session_->retentionStatus();
        if (!retention.isEmpty())
            text += QLatin1Char('\n') + retention;
        status_->setText(text);
    } else if (!listingStatus_.isEmpty()) {
        status_->setText(listingStatus_);
    } else if (tools.captureHelper.isEmpty()) {
        start_->setEnabled(false);
        status_->setText(tr("Uygulamanın yanında ağ yakalama yardımcısı bulunamadı."));
    } else {
        status_->clear();
    }
}

} // namespace agp
