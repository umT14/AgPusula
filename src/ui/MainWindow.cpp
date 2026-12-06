#include "ui/MainWindow.h"

#include "export/Csv.h"
#include "model/PacketFilter.h"
#include "ui/CaptureDialog.h"
#include "ui/FindingsPanel.h"

#include <QComboBox>
#include <QCloseEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QSplitter>
#include <QStatusBar>
#include <QStringList>
#include <QTableView>
#include <QTabWidget>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>
#include <algorithm>
#include <utility>

static void registerSample()
{
    Q_INIT_RESOURCE(sample_capture);
}

namespace agp {

MainWindow::MainWindow(Tools tools, QWidget *parent)
    : QMainWindow(parent), session_(new Session(std::move(tools), this)),
      filter_(new PacketFilter(this)), table_(new QTableView), presets_(new QComboBox),
      protocol_(new QComboBox), search_(new QLineEdit), source_(new QLabel),
      details_(new QLabel), findings_(new FindingsPanel), inspection_(new QTabWidget),
      counters_(new QLabel), retention_(new QLabel), previous_(new QPushButton(tr("Önceki aralık"))),
      next_(new QPushButton(tr("Sonraki aralık"))), captureDialog_(new CaptureDialog(session_, this))
{
    setWindowTitle(tr("AğPusula"));
    resize(1190, 680);
    setMinimumSize(780, 470);
    filter_->setSourceModel(&session_->model());
    table_->setObjectName(QStringLiteral("packetTable"));
    table_->setModel(filter_);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    table_->setWordWrap(false);
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(27);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setColumnWidth(PacketTableModel::Time, 172);
    table_->setColumnWidth(PacketTableModel::Source, 123);
    table_->setColumnWidth(PacketTableModel::Destination, 123);
    table_->setColumnWidth(PacketTableModel::Label, 84);
    table_->setColumnWidth(PacketTableModel::Length, 82);

    auto *actions = addToolBar(tr("Yakalama işlemleri"));
    actions->setMovable(false);
    open_ = actions->addAction(tr("Dosya aç…"), this, &MainWindow::chooseCapture);
    open_->setShortcut(QKeySequence::Open);
    exampleAction_ = actions->addAction(tr("Örneği aç"), this, &MainWindow::openExample);
    live_ = actions->addAction(tr("Canlı yakalama…"), captureDialog_, &CaptureDialog::showSetup);
    stop_ = actions->addAction(tr("Durdur"), session_, &Session::stopCapture);
    cancel_ = actions->addAction(tr("Okumayı iptal et"), session_, &Session::cancel);
    actions->addSeparator();
    csv_ = actions->addAction(tr("Görünenleri CSV’ye aktar…"), this, &MainWindow::chooseCsv);
    saveCapture_ = actions->addAction(tr("Yakalamayı PCAPNG olarak kaydet…"), this, [this] { chooseCaptureSave(); });
    saveCapture_->setShortcut(QKeySequence::Save);

    presets_->setObjectName(QStringLiteral("presetFilter"));
    presets_->addItems({tr("Tüm trafik"), tr("DNS"), tr("Web (HTTP/TLS)")});
    presets_->setAccessibleName(tr("Hazır filtre"));
    protocol_->setObjectName(QStringLiteral("protocolFilter"));
    protocol_->addItem(tr("Tüm protokoller"));
    for (const auto type : {Protocol::Dns, Protocol::Http, Protocol::Tls, Protocol::Icmp,
                            Protocol::Tcp, Protocol::Udp, Protocol::Other})
        protocol_->addItem(protocolLabel(type), static_cast<int>(type));
    protocol_->setAccessibleName(tr("Protokol filtresi"));
    search_->setObjectName(QStringLiteral("packetSearch"));
    search_->setPlaceholderText(tr("Kaynak IP, hedef IP veya protokol ara"));
    search_->setAccessibleName(tr("Paket ara"));
    search_->setClearButtonEnabled(true);

    auto *filters = new QHBoxLayout;
    filters->addWidget(presets_);
    filters->addWidget(protocol_);
    filters->addWidget(search_, 1);

    auto *detailPage = new QWidget;
    auto *inspectionLayout = new QVBoxLayout(detailPage);
    details_->setObjectName(QStringLiteral("packetDetails"));
    details_->setWordWrap(true);
    details_->setTextFormat(Qt::PlainText);
    details_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    inspectionLayout->addWidget(details_);
    inspectionLayout->addStretch();
    auto *detailScroll = new QScrollArea;
    detailScroll->setFrameShape(QFrame::NoFrame);
    detailScroll->setWidgetResizable(true);
    detailScroll->setWidget(detailPage);
    inspection_->setObjectName(QStringLiteral("packetInspection"));
    inspection_->addTab(detailScroll, tr("Ayrıntı"));
    inspection_->addTab(findings_, tr("Bulgular"));
    auto *split = new QSplitter;
    split->addWidget(table_);
    split->addWidget(inspection_);
    split->setCollapsible(0, false);
    split->setSizes({850, 320});
    split->setStretchFactor(0, 1);

    source_->setTextFormat(Qt::PlainText);
    auto titleFont = source_->font();
    titleFont.setBold(true);
    source_->setFont(titleFont);
    retention_->setWordWrap(true);
    retention_->setTextFormat(Qt::PlainText);
    counters_->setObjectName(QStringLiteral("packetCounters"));
    previous_->setObjectName(QStringLiteral("previousWindow"));
    next_->setObjectName(QStringLiteral("nextWindow"));
    auto *navigation = new QHBoxLayout;
    navigation->addWidget(counters_, 1);
    navigation->addWidget(previous_);
    navigation->addWidget(next_);

    auto *central = new QWidget(this);
    auto *layout = new QVBoxLayout(central);
    layout->setContentsMargins(14, 12, 14, 10);
    layout->addWidget(source_);
    layout->addLayout(filters);
    layout->addWidget(split, 1);
    layout->addLayout(navigation);
    layout->addWidget(retention_);
    setCentralWidget(central);
    setTabOrder(presets_, protocol_);
    setTabOrder(protocol_, search_);
    setTabOrder(search_, table_);
    setTabOrder(table_, previous_);
    setTabOrder(previous_, next_);

    connect(presets_, &QComboBox::currentIndexChanged, this, [this](int index) {
        filter_->setPreset(static_cast<PacketFilter::Preset>(index));
        refresh();
    });
    connect(protocol_, &QComboBox::currentIndexChanged, this, [this](int index) {
        filter_->setProtocol(index ? std::optional(static_cast<Protocol>(protocol_->currentData().toInt()))
                                  : std::nullopt);
        refresh();
    });
    connect(search_, &QLineEdit::textChanged, this, [this](const QString &text) {
        filter_->setSearch(text);
        refresh();
    });
    connect(table_->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, &MainWindow::showSelectedPacket);
    connect(table_->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, &MainWindow::showSelectedPacket);
    connect(&session_->model(), &QAbstractItemModel::modelReset, this, &MainWindow::showSelectedPacket);
    connect(session_, &Session::changed, this, &MainWindow::refresh);
    connect(session_, &Session::saveFinished, this, &MainWindow::showSaveResult);
    connect(captureDialog_, &CaptureDialog::startRequested, this, [this](const QString &name) {
        withRecordingDecision([this, name] {
            pendingEvidence_ = 0;
            session_->startCapture(name);
        });
    });
    connect(session_, &Session::findingsChanged, this, [this](bool available) {
        const auto &report = session_->findings();
        findings_->setReport(report, session_->progress().time, available);
        const auto count = report.dns.size() + report.tcp.size();
        inspection_->setTabText(1, count ? tr("Bulgular (%1)").arg(count) : tr("Bulgular"));
    });
    connect(findings_, &FindingsPanel::evidenceRequested, this, &MainWindow::showEvidence);
    connect(table_, &QTableView::clicked, this, [this] { inspection_->setCurrentIndex(0); });
    connect(previous_, &QPushButton::clicked, this, &MainWindow::loadPrevious);
    connect(next_, &QPushButton::clicked, this, &MainWindow::loadNext);
    showSelectedPacket();
    refresh();
}

void MainWindow::openCapture(const QString &path)
{
    if (path.isEmpty())
        return;
    withRecordingDecision([this, path] {
        pendingEvidence_ = 0;
        session_->openFile(path);
    });
}

void MainWindow::openExample()
{
    static const bool registered = [] { registerSample(); return true; }();
    Q_UNUSED(registered);
    if (!example_)
        example_ = std::make_unique<QTemporaryDir>();
    const auto path = example_->filePath(QStringLiteral("ornek-bulgular.pcapng"));
    if (example_->isValid() && (QFile::exists(path) || QFile::copy(QStringLiteral(":/ornek/etiketler-30.pcapng"), path)))
        openCapture(path);
    else
        QMessageBox::warning(this, tr("Örnek açılamadı"), tr("Geçici klasöre yazma erişimini kontrol edin."));
}

bool MainWindow::exportVisible(const QString &path) const
{
    return exportCsv(*filter_, path);
}

void MainWindow::chooseCapture()
{
    const auto path = QFileDialog::getOpenFileName(this, tr("Yakalama dosyası aç"), {},
        tr("Yakalama dosyaları (*.pcap *.pcapng *.cap);;Tüm dosyalar (*)"),
        nullptr, QFileDialog::DontUseNativeDialog);
    openCapture(path);
}

void MainWindow::chooseCsv()
{
    QFileDialog dialog(this, tr("Görünenleri CSV’ye aktar"), {}, tr("CSV dosyası (*.csv)"));
    dialog.setOption(QFileDialog::DontUseNativeDialog);
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setDefaultSuffix(QStringLiteral("csv"));
    if (dialog.exec() != QDialog::Accepted)
        return;
    if (exportVisible(dialog.selectedFiles().constFirst()))
        statusBar()->showMessage(tr("Görünen çerçeveler CSV dosyasına yazıldı."), 4500);
    else
        QMessageBox::warning(this, tr("CSV yazılamadı"), tr("Yazılabilir bir konum seçip yeniden deneyin."));
}

void MainWindow::refresh()
{
    const auto &model = session_->model();
    const auto rows = model.rowCount();
    const quint64 first = rows ? model.packet(0).frame : 0;
    const quint64 last = rows ? model.packet(rows - 1).frame : 0;
    const auto total = session_->progress().frames;
    const bool review = session_->state() == Session::State::Review;
    const auto range = rows ? tr("%1–%2").arg(first).arg(last) : tr("—");
    const auto name = QFileInfo(session_->path()).fileName();
    const auto device = session_->interface();
    const auto state = session_->state();
    source_->setText(!device.isEmpty() ? tr("Canlı yakalama · %1").arg(device)
                   : name.isEmpty() ? tr("Paketler") : name);
    const auto countText = session_->isRecording()
        ? session_->ring().captured ? tr("%1 yakalanan çerçeve").arg(*session_->ring().captured)
                                     : tr("%1 çözümlenen çerçeve").arg(total)
        : session_->hasRecording() && total != session_->retainedFrames()
            ? tr("%1 çerçeve diskte · %2 çözümlendi").arg(session_->retainedFrames()).arg(total)
        : session_->hasRecording() ? tr("%1 çerçeve diskte").arg(session_->retainedFrames())
                                   : tr("%1 toplam çerçeve").arg(total);
    counters_->setText(tr("%1 eşleşme · %2 satır (%3) · %4")
                           .arg(filter_->rowCount()).arg(rows).arg(range, countText));
    const auto interval = session_->retentionStatus();
    retention_->setText(interval);
    retention_->setVisible(!interval.isEmpty());
    const bool saving = state == Session::State::Saving;
    const bool canReplace = !session_->isRecording() && !saving;
    open_->setEnabled(canReplace);
    exampleAction_->setEnabled(canReplace);
    live_->setEnabled(!saving);
    stop_->setEnabled(state == Session::State::Starting || state == Session::State::Capturing);
    cancel_->setText(saving ? tr("Kaydetmeyi iptal et") : tr("Okumayı iptal et"));
    cancel_->setEnabled(state == Session::State::Reading || saving);
    saveCapture_->setEnabled(review && session_->hasRecording());
    csv_->setEnabled(filter_->rowCount() > 0);
    previous_->setEnabled(review && first > 1);
    next_->setEnabled(review && last && last < total);
    statusBar()->showMessage(session_->status());
    if (review && pendingEvidence_) {
        const auto frame = std::exchange(pendingEvidence_, 0);
        if (!selectEvidence(frame))
            statusBar()->showMessage(tr("Çerçeve %1 yeniden yüklenemedi.").arg(frame));
    }
    if (review && closeAfterRecording_) {
        closeAfterRecording_ = false;
        QTimer::singleShot(0, this, &MainWindow::close);
    }
}

void MainWindow::showSelectedPacket()
{
    const auto selection = table_->selectionModel()->selectedRows();
    const auto viewIndex = selection.isEmpty() ? table_->currentIndex() : selection.constFirst();
    const auto index = filter_->mapToSource(viewIndex);
    if (!index.isValid()) {
        details_->setText(tr("Ayrıntıları görmek için bir paket seçin."));
        return;
    }
    const auto &packet = session_->model().packet(index.row());
    auto text = tr("Çerçeve %1 · %2\n%3\n\nYakalama zamanı (yerel) · %4")
        .arg(packet.frame).arg(protocolLabel(packet.primary), packet.description, timeLabel(packet.epochNanoseconds));
    if (const auto first = session_->firstPacketTime()) {
        const double elapsedSeconds = (static_cast<long double>(packet.epochNanoseconds) - *first) / 1'000'000'000;
        const QLocale locale(QLocale::Turkish, QLocale::Turkey);
        text += tr("\nİlk pakete göre · %1 sn").arg(locale.toString(elapsedSeconds, 'f', 3));
    }
    QStringList ipVersions;
    if (packet.hasIpv4)
        ipVersions.append(QStringLiteral("IPv4"));
    if (packet.hasIpv6)
        ipVersions.append(QStringLiteral("IPv6"));
    const auto ipVersion = ipVersions.isEmpty() ? tr("IP başlığı yok") : ipVersions.join(QStringLiteral(" / "));
    text += tr("\nIP sürümü · %1\n\nKaynak · %2\nHedef · %3").arg(ipVersion, packet.source, packet.destination);
    if (packet.sourcePort || packet.destinationPort)
        text += tr("\nBağlantı noktaları · %1 → %2").arg(packet.sourcePort).arg(packet.destinationPort);
    text += tr("\nPaket boyutu · %1 bayt").arg(packet.length);
    if (packet.capturedLength < packet.length)
        text += tr("\nYakalanan bölüm · %1 bayt").arg(packet.capturedLength);
    if (packet.rotation)
        text += tr("\nÖnizleme bölümü %1 · Çerçeve %2").arg(packet.rotation).arg(packet.segmentFrame);
    const auto explanation = protocolExplanation(packet.primary);
    if (!explanation.isEmpty())
        text += QStringLiteral("\n\n") + explanation;
    details_->setText(text);
}

void MainWindow::loadPrevious()
{
    const auto &model = session_->model();
    if (model.rowCount() && model.packet(0).frame > 1) {
        const auto last = model.packet(0).frame - 1;
        session_->loadWindow({last > PacketTableModel::Limit ? last - PacketTableModel::Limit + 1 : 1, last});
    }
}

void MainWindow::loadNext()
{
    const auto &model = session_->model();
    if (model.rowCount()) {
        const auto first = model.packet(model.rowCount() - 1).frame + 1;
        session_->loadWindow({first, std::min(first + PacketTableModel::Limit - 1, session_->progress().frames)});
    }
}

void MainWindow::showEvidence(quint64 frame)
{
    if (selectEvidence(frame) || session_->state() != Session::State::Review)
        return;
    if (frame > session_->progress().frames)
        return;
    pendingEvidence_ = frame;
    const auto first = ((frame - 1) / PacketTableModel::Limit) * PacketTableModel::Limit + 1;
    session_->loadWindow({first, first + PacketTableModel::Limit - 1});
}

bool MainWindow::selectEvidence(quint64 frame)
{
    const auto row = session_->model().rowForFrame(frame);
    if (row < 0)
        return false;
    const auto source = session_->model().index(row, 0);
    if (!filter_->mapFromSource(source).isValid()) {
        presets_->setCurrentIndex(0);
        protocol_->setCurrentIndex(0);
        search_->clear();
    }
    const auto index = filter_->mapFromSource(source);
    table_->setCurrentIndex(index);
    table_->selectRow(index.row());
    table_->scrollTo(index);
    inspection_->setCurrentIndex(0);
    table_->setFocus();
    return true;
}

bool MainWindow::chooseCaptureSave()
{
    const auto interval = session_->retentionStatus();
    QFileDialog dialog(this, tr("Yakalamayı PCAPNG olarak kaydet"), QStringLiteral("yakalama.pcapng"),
                       tr("PCAPNG kaydı (*.pcapng)"));
    dialog.setOption(QFileDialog::DontUseNativeDialog);
    dialog.setAcceptMode(QFileDialog::AcceptSave);
    dialog.setDefaultSuffix(QStringLiteral("pcapng"));
    if (!interval.isEmpty())
        dialog.setLabelText(QFileDialog::FileName, interval + tr("\nDosya adı"));
    if (dialog.exec() != QDialog::Accepted)
        return false;
    if (session_->saveCapture(dialog.selectedFiles().constFirst()))
        return true;
    QMessageBox::warning(this, tr("Kayıt başlatılamadı"), tr("Başka bir konum seçip yeniden deneyin."));
    return false;
}

void MainWindow::withRecordingDecision(std::function<void()> action)
{
    if (!session_->unsaved()) {
        action();
        return;
    }
    QMessageBox prompt(QMessageBox::Question, tr("Kaydedilmemiş yakalama"),
        tr("Diskte kalan yakalama saklansın mı?\n%1").arg(session_->retentionStatus()),
        QMessageBox::NoButton, this);
    auto *save = prompt.addButton(tr("PCAPNG olarak kaydet"), QMessageBox::AcceptRole);
    auto *discard = prompt.addButton(tr("Yakalamayı at"), QMessageBox::DestructiveRole);
    auto *back = prompt.addButton(tr("Vazgeç"), QMessageBox::RejectRole);
    prompt.setDefaultButton(save);
    prompt.setEscapeButton(back);
    prompt.exec();
    if (prompt.clickedButton() == discard) {
        session_->discardRecording();
        action();
    } else if (prompt.clickedButton() == save && chooseCaptureSave()) {
        afterSave_ = std::move(action);
    }
}

void MainWindow::showSaveResult(SaveError error)
{
    auto next = std::exchange(afterSave_, {});
    const bool closeWhenFinished = std::exchange(closeAfterSave_, false);
    if (error == SaveError::None) {
        statusBar()->showMessage(tr("Diskte kalan kayıt PCAPNG dosyasına kaydedildi."), 6000);
        if (next)
            next();
    } else if (error == SaveError::Cancelled) {
        statusBar()->showMessage(tr("Kaydetme iptal edildi. Kayıt yeniden kaydedilebilir."), 6000);
    } else {
        const auto text = error == SaveError::Destination
            ? tr("Hedefe yazılamadı. Yazma iznini ve boş disk alanını kontrol edip yeniden deneyin.")
            : tr("Kayıt bölümleri okunamadı veya birleştirilemedi. Kayıt korunuyor. Yeniden deneyebilirsiniz.");
        QMessageBox::warning(this, tr("PCAPNG kaydedilemedi"), text);
    }
    if (closeWhenFinished)
        QTimer::singleShot(0, this, &MainWindow::close);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (session_->isRecording()) {
        event->ignore();
        closeAfterRecording_ = true;
        session_->stopCapture();
    } else if (session_->state() == Session::State::Saving) {
        event->ignore();
        closeAfterSave_ = true;
    } else if (session_->unsaved()) {
        event->ignore();
        withRecordingDecision([this] { QTimer::singleShot(0, this, &MainWindow::close); });
    } else {
        session_->cancel();
        captureDialog_->close();
        QMainWindow::closeEvent(event);
    }
}

} // namespace agp
