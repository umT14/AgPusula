#include "session/Session.h"

#include <QFileInfo>

namespace agp {

Session::Session(Tools tools, QObject *parent)
    : QObject(parent), tools_(std::move(tools)), decoder_(tools_.tshark)
{
    connect(&decoder_, &Decoder::batchReady, this, [this](quint64 id, QList<Packet> packets,
                                                        const DecodeProgress &progress) {
        if (id != job_)
            return;
        if (!receivedRows_) {
            model_.clear();
            receivedRows_ = true;
        }
        if (initial_)
            progress_ = progress;
        model_.append(std::move(packets));
        emit changed();
    });
    connect(&decoder_, &Decoder::completed, this, [this](quint64 id, const DecodeResult &result) {
        if (id != job_)
            return;
        if (initial_) {
            progress_ = result.progress;
            findings_ = result.findings;
            emit findingsChanged(true);
        }
        error_ = result.error;
        state_ = State::Review;
        emit changed();
    });
}

void Session::openFile(const QString &path)
{
    if (path.isEmpty())
        return;
    path_ = QFileInfo(path).absoluteFilePath();
    progress_ = {};
    findings_ = {};
    emit findingsChanged(false);
    model_.clear();
    read({}, true);
}

void Session::loadWindow(FrameRange range)
{
    if (state_ == State::Review && range.first <= progress_.frames)
        read(range, false);
}

void Session::read(FrameRange range, bool initial)
{
    initial_ = initial;
    receivedRows_ = initial;
    error_ = DecodeError::None;
    state_ = State::Reading;
    decoder_.start({++job_, path_, range, initial});
    emit changed();
}

void Session::cancel()
{
    if (state_ == State::Reading)
        decoder_.cancel();
}

QString Session::status() const
{
    if (state_ == State::Empty)
        return tools_.tshark.isEmpty()
            ? tr("Dosya okumak için TShark kurun. macOS’ta Wireshark uygulaması TShark’ı içerir.")
            : tr("Paketleri incelemek için bir PCAP veya PCAPNG dosyası açın.");
    if (state_ == State::Reading)
        return initial_ ? tr("Dosya okunuyor…") : tr("Çerçeve aralığı yükleniyor…");
    switch (error_) {
    case DecodeError::None:
        return progress_.truncatedFrames ? tr("Okuma tamamlandı. %1 çerçeve kısaltılmış.")
                                              .arg(progress_.truncatedFrames) : tr("Okuma tamamlandı.");
    case DecodeError::Cancelled: return tr("Okuma iptal edildi. Okunabilen çerçeveler gösteriliyor.");
    case DecodeError::MissingTool: return tr("TShark başlatılamadı. Wireshark araçlarının kurulumunu kontrol edin.");
    case DecodeError::UnsupportedTool: return tr("TShark sürümü veya alanları uyumsuz. Wireshark araçlarını güncelleyin.");
    case DecodeError::OpenFailed: return tr("Dosya okunamadı. Geçerli ve okunabilir bir PCAP veya PCAPNG seçin.");
    case DecodeError::Damaged: return tr("Kayıt kesik veya bozuk. Okunabilen çerçeveler gösteriliyor.");
    case DecodeError::Crashed: return tr("TShark beklenmedik biçimde kapandı. Dosyayı yeniden açabilirsiniz.");
    case DecodeError::Timeout: return tr("TShark zamanında yanıt vermedi. Dosyayı yeniden açabilirsiniz.");
    }
    return {};
}

} // namespace agp
