#include "session/Session.h"

#include <QDir>
#include <QFileInfo>
#include <QLocale>
#include <algorithm>

namespace agp {

Session::Session(Tools tools, QObject *parent)
    : QObject(parent), tools_(std::move(tools)), capture_(tools_.dumpcap),
      decoder_(tools_.tshark, tools_.mergecap)
{
    connect(&decoder_, &Decoder::batchReady, this, &Session::onBatch);
    connect(&decoder_, &Decoder::completed, this, &Session::onDecoded);
    connect(&capture_, &Capture::interfacesReady, this, &Session::interfacesReady);
    connect(&capture_, &Capture::preview, this, &Session::onPreview);
    connect(&capture_, &Capture::stopped, this, &Session::onStopped);
}

bool Session::isRecording() const
{
    return state_ == State::Starting || state_ == State::Capturing || state_ == State::Stopping;
}

quint64 Session::retainedFrames() const
{
    quint64 count = 0;
    for (const auto &segment : retained_)
        count += segment.frames;
    return count;
}

void Session::clear()
{
    ++job_;
    decoder_.cancel();
    captureDirectory_.reset();
    state_ = State::Empty;
    path_.clear();
    interface_.clear();
    progress_ = {};
    firstPacketTime_.reset();
    findings_ = {};
    retained_.clear();
    ring_ = {};
    error_ = DecodeError::None;
    captureError_ = CaptureError::None;
    activePreview_ = previewedRotation_ = previewFrames_ = 0;
    peakPreviewQueue_ = 0;
    previewGap_ = false;
    previewAge_.invalidate();
    unsaved_ = false;
    model_.clear();
    emit findingsChanged(false);
}

void Session::openFile(const QString &path)
{
    if (path.isEmpty() || isRecording() || state_ == State::Saving || unsaved_)
        return;
    clear();
    path_ = QFileInfo(path).absoluteFilePath();
    read({}, ReadKind::File);
}

void Session::loadWindow(FrameRange range)
{
    if (state_ == State::Review && range.first && range.first <= progress_.frames) {
        const auto last = std::min(range.first + PacketTableModel::Limit - 1, progress_.frames);
        range.last = range.last ? std::min(last, range.last) : last;
        if (range.last >= range.first)
            read(range, ReadKind::Window);
    }
}

void Session::read(FrameRange range, ReadKind kind)
{
    kind_ = kind;
    receivedRows_ = kind != ReadKind::Window;
    error_ = DecodeError::None;
    state_ = kind == ReadKind::Final ? State::Stopping : State::Reading;
    DecodeRequest request;
    request.id = ++job_;
    request.path = path_;
    request.window = range;
    request.collectFindings = kind != ReadKind::Window;
    request.segments = segmentPaths(retained_);
    request.completeScope = !ring_.gap && captureError_ == CaptureError::None;
    if (!retained_.isEmpty())
        request.expectedFrames = retainedFrames();
    decoder_.start(std::move(request));
    emit changed();
}

void Session::onBatch(quint64 id, QList<Packet> packets, const DecodeProgress &progress)
{
    if (id != job_)
        return;
    if (kind_ == ReadKind::Preview) {
        if (state_ != State::Capturing || activePreview_ < ring_.oldestRotation)
            return;
        for (auto &packet : packets) {
            packet.rotation = activePreview_;
            packet.segmentFrame = packet.frame;
            packet.frame += previewFrames_;
        }
        progress_ = progress;
        progress_.frames += previewFrames_;
        previewAge_.restart();
    } else {
        if (!receivedRows_) {
            model_.clear();
            receivedRows_ = true;
        }
        if (kind_ != ReadKind::Window)
            progress_ = progress;
    }
    if (!firstPacketTime_ && !packets.isEmpty())
        firstPacketTime_ = packets.constFirst().epochNanoseconds;
    model_.append(std::move(packets));
    emit changed();
}

void Session::onDecoded(quint64 id, const DecodeResult &result)
{
    if (id != job_)
        return;
    if (kind_ == ReadKind::Preview) {
        previewFrames_ += result.progress.frames;
        progress_.frames = previewFrames_;
        previewGap_ |= result.error != DecodeError::None;
        previewedRotation_ = activePreview_;
        activePreview_ = 0;
        startNextPreview();
    } else {
        state_ = State::Review;
        error_ = result.error;
        if (kind_ != ReadKind::Window) {
            progress_ = result.progress;
            findings_ = result.findings;
            emit findingsChanged(true);
        }
    }
    emit changed();
}

void Session::cancel()
{
    if (state_ == State::Reading)
        decoder_.cancel();
    else if (state_ == State::Saving)
        save_->cancel();
}

void Session::listInterfaces()
{
    capture_.listInterfaces();
}

void Session::startCapture(const QString &device, const CaptureOptions &options)
{
    if ((device.isEmpty() && options.syntheticInput.isEmpty()) || isRecording() || state_ == State::Saving
        || unsaved_)
        return;
    if (tools_.tshark.isEmpty() || tools_.dumpcap.isEmpty() || tools_.mergecap.isEmpty()) {
        captureError_ = CaptureError::MissingTool;
        emit changed();
        return;
    }
    clear();
    captureDirectory_ = std::make_unique<QTemporaryDir>(QDir::temp().filePath(QStringLiteral("agpusula-yakalama-XXXXXX")));
    interface_ = device;
    if (!captureDirectory_->isValid()) {
        captureError_ = CaptureError::Directory;
        state_ = State::Review;
    } else {
        state_ = State::Starting;
        capture_.start(++captureId_, device, captureDirectory_->path(), options);
    }
    emit changed();
}

void Session::stopCapture()
{
    if (state_ != State::Starting && state_ != State::Capturing)
        return;
    state_ = State::Stopping;
    ++job_;
    decoder_.cancel();
    activePreview_ = 0;
    capture_.stop();
    emit changed();
}

void Session::onPreview(quint64 id, const RingSnapshot &ring)
{
    if (id != captureId_ || (state_ != State::Starting && state_ != State::Capturing))
        return;
    ring_ = ring;
    if (ring.started)
        state_ = State::Capturing;
    if (ring_.oldestRotation)
        model_.expireBefore(ring_.oldestRotation);
    startNextPreview();
    emit changed();
}

void Session::startNextPreview()
{
    if (state_ != State::Capturing)
        return;
    const auto next = std::upper_bound(ring_.closed.cbegin(), ring_.closed.cend(),
        std::max(previewedRotation_, activePreview_),
        [](quint64 rotation, const Segment &segment) { return rotation < segment.rotation; });
    peakPreviewQueue_ = std::max(peakPreviewQueue_, static_cast<int>(ring_.closed.cend() - next));
    if (activePreview_ || next == ring_.closed.cend())
        return;
    previewGap_ |= next->rotation != previewedRotation_ + 1;
    activePreview_ = next->rotation;
    kind_ = ReadKind::Preview;
    DecodeRequest request;
    request.id = ++job_;
    request.path = next->path;
    request.collectFindings = false;
    decoder_.start(std::move(request));
}

void Session::onStopped(quint64 id, const CaptureResult &result)
{
    if (id != captureId_)
        return;
    ++job_;
    decoder_.cancel();
    activePreview_ = 0;
    ring_ = result.ring;
    captureError_ = result.error;
    retained_ = ring_.closed;
    unsaved_ = !retained_.isEmpty();
    progress_ = {};
    firstPacketTime_.reset();
    model_.clear();
    if (retained_.isEmpty()) {
        state_ = State::Review;
        captureDirectory_.reset();
        emit changed();
    } else {
        read({}, ReadKind::Final);
    }
}

bool Session::saveCapture(const QString &path)
{
    if (state_ != State::Review || !hasRecording() || path.isEmpty())
        return false;
    const QFileInfo destination(path);
    if (destination.dir().canonicalPath() == QDir(captureDirectory_->path()).canonicalPath())
        return false;
    state_ = State::Saving;
    save_ = std::make_unique<SaveCapture>(tools_.mergecap, segmentPaths(retained_), destination.absoluteFilePath());
    connect(save_.get(), &QThread::finished, this, [this] {
        const auto result = save_->result();
        save_.reset();
        if (result == SaveError::None)
            unsaved_ = false;
        state_ = State::Review;
        emit changed();
        emit saveFinished(result);
    });
    save_->start();
    emit changed();
    return true;
}

QString Session::retentionStatus() const
{
    if (state_ == State::Starting || state_ == State::Capturing) {
        if (ring_.oldest.isValid()) {
            const QLocale locale(QLocale::Turkish, QLocale::Turkey);
            return tr("Diskte yaklaşık %1 – şimdi · %2 bölüm")
                .arg(locale.toString(ring_.oldest, QStringLiteral("HH:mm:ss"))).arg(ring_.files);
        }
        return tr("Diskteki ilk bölüm bekleniyor.");
    }
    if (!retained_.isEmpty() && progress_.time.valid)
        return tr("Diskteki kayıt %1 – %2 · %3 bölüm")
            .arg(timeLabel(progress_.time.first), timeLabel(progress_.time.last)).arg(retained_.size());
    if (!retained_.isEmpty())
        return tr("Diskte %1 bölüm var.").arg(retained_.size());
    return {};
}

QString Session::captureStatus() const
{
    switch (captureError_) {
    case CaptureError::None: break;
    case CaptureError::MissingTool:
        return tr("Canlı yakalama için TShark, dumpcap ve mergecap kurulu olmalıdır.");
    case CaptureError::Directory: return tr("Özel geçici klasör açılamadı. Yazma erişimini kontrol edin.");
    case CaptureError::Permission: return tr("Arayüzde yakalama izni yok. %1").arg(permissionHelp());
    case CaptureError::DiskFull: return tr("Disk alanı yetersiz. Yakalama durdu. Okunabilen bölümler saklandı.");
    case CaptureError::Budget: return tr("Geçici kayıt sınırı aşıldı. Yakalama durdu.");
    case CaptureError::Timeout: return tr("dumpcap zamanında yanıt vermedi. Okunabilen bölümler saklandı.");
    case CaptureError::Crashed: return tr("dumpcap beklenmedik biçimde kapandı. Okunabilen bölümler saklandı.");
    case CaptureError::Failed: return tr("Yakalama sona erdi. Arayüzü ve yakalama ayarlarını kontrol edin.");
    }
    if (state_ == State::Starting)
        return tr("Arayüz açılıyor…");
    if (state_ == State::Stopping)
        return tr("Yakalama durduruluyor ve diskteki bölümler birleştiriliyor…");
    if (state_ == State::Capturing) {
        QString text;
        if (activePreview_ && !ring_.closed.isEmpty() && activePreview_ < ring_.closed.constLast().rotation)
            text = tr("Yakalama sürüyor · Önizleme bölümleri sırada.");
        else if (!previewAge_.isValid() || previewAge_.elapsed() >= 4000)
            text = tr("Yakalama sürüyor · Önizleme için yeni trafik bekleniyor.");
        else
            text = tr("Yakalama sürüyor · Son önizleme %1 sn önce.").arg(previewAge_.elapsed() / 1000);
        if (previewGap_)
            text += tr(" Önizlemede atlanan bölüm var.");
        return text;
    }
    return {};
}

QString Session::status() const
{
    if (state_ == State::Saving)
        return tr("PCAPNG kaydediliyor…");
    const auto captureText = captureStatus();
    if (!captureText.isEmpty())
        return captureText;
    if (state_ == State::Empty)
        return tools_.tshark.isEmpty()
            ? tr("Dosya okumak için TShark kurun. macOS’ta Wireshark uygulaması TShark’ı içerir.")
            : tr("Paketleri incelemek için bir PCAP veya PCAPNG dosyası açın.");
    if (state_ == State::Reading)
        return kind_ == ReadKind::File ? tr("Dosya okunuyor…") : tr("Çerçeve aralığı yükleniyor…");
    switch (error_) {
    case DecodeError::None:
        if (ring_.gap)
            return tr("Kayıtta boşluk var. Okunabilen bölümler gösteriliyor.");
        if (!interface_.isEmpty())
            return tr("Yakalama durduruldu. Diskte kalan kayıt incelenebilir ve kaydedilebilir.");
        return progress_.truncatedFrames ? tr("Okuma tamamlandı. %1 çerçeve kısaltılmış.")
                                              .arg(progress_.truncatedFrames) : tr("Okuma tamamlandı.");
    case DecodeError::Cancelled: return tr("Okuma iptal edildi. Okunabilen çerçeveler gösteriliyor.");
    case DecodeError::MissingTool: return tr("TShark başlatılamadı. Wireshark araçlarının kurulumunu kontrol edin.");
    case DecodeError::UnsupportedTool: return tr("TShark sürümü veya alanları uyumsuz. Wireshark araçlarını güncelleyin.");
    case DecodeError::OpenFailed: return tr("Dosya okunamadı. Geçerli ve okunabilir bir PCAP veya PCAPNG seçin.");
    case DecodeError::Damaged: return tr("Kayıt kesik veya bozuk. Okunabilen çerçeveler gösteriliyor.");
    case DecodeError::Crashed: return tr("TShark beklenmedik biçimde kapandı. Dosyayı yeniden açabilirsiniz.");
    case DecodeError::Timeout: return tr("TShark zamanında yanıt vermedi. Dosyayı yeniden açabilirsiniz.");
    case DecodeError::MergeFailed: return tr("Kayıt bölümleri birleştirilemedi. Dosyaların ve mergecap aracının erişimini kontrol edin.");
    }
    return {};
}

} // namespace agp
