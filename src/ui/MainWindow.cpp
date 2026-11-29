#include "ui/MainWindow.h"

#include "export/Csv.h"
#include "model/PacketFilter.h"

#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSplitter>
#include <QStatusBar>
#include <QTableView>
#include <QToolBar>
#include <QVBoxLayout>
#include <algorithm>

namespace agp {

MainWindow::MainWindow(Tools tools, QWidget *parent)
    : QMainWindow(parent), session_(new Session(std::move(tools), this)),
      filter_(new PacketFilter(this)), table_(new QTableView), presets_(new QComboBox),
      protocol_(new QComboBox), search_(new QLineEdit), source_(new QLabel),
      details_(new QLabel), counters_(new QLabel), previous_(new QPushButton(tr("Önceki aralık"))),
      next_(new QPushButton(tr("Sonraki aralık")))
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
    auto *open = actions->addAction(tr("Dosya aç…"), this, &MainWindow::chooseCapture);
    open->setShortcut(QKeySequence::Open);
    cancel_ = actions->addAction(tr("Okumayı iptal et"), session_, &Session::cancel);
    actions->addSeparator();
    csv_ = actions->addAction(tr("Görünenleri CSV’ye aktar…"), this, &MainWindow::chooseCsv);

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

    auto *inspection = new QWidget;
    auto *inspectionLayout = new QVBoxLayout(inspection);
    auto *detailTitle = new QLabel(tr("Çerçeve ayrıntıları"), inspection);
    auto titleFont = detailTitle->font();
    titleFont.setBold(true);
    detailTitle->setFont(titleFont);
    inspectionLayout->addWidget(detailTitle);
    details_->setObjectName(QStringLiteral("packetDetails"));
    details_->setWordWrap(true);
    details_->setTextFormat(Qt::PlainText);
    details_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    inspectionLayout->addWidget(details_);
    inspectionLayout->addStretch();
    auto *split = new QSplitter;
    split->addWidget(table_);
    split->addWidget(inspection);
    split->setCollapsible(0, false);
    split->setSizes({900, 270});
    split->setStretchFactor(0, 1);

    source_->setTextFormat(Qt::PlainText);
    source_->setFont(titleFont);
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
    connect(&session_->model(), &QAbstractItemModel::modelReset, this, &MainWindow::showSelectedPacket);
    connect(session_, &Session::changed, this, &MainWindow::refresh);
    connect(previous_, &QPushButton::clicked, this, &MainWindow::loadPrevious);
    connect(next_, &QPushButton::clicked, this, &MainWindow::loadNext);
    showSelectedPacket();
    refresh();
}

void MainWindow::openCapture(const QString &path)
{
    session_->openFile(path);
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
    source_->setText(name.isEmpty() ? tr("Paketler") : name);
    counters_->setText(tr("%1 eşleşme · %2 satır (%3) · %4 toplam çerçeve")
                           .arg(filter_->rowCount()).arg(rows).arg(range).arg(total));
    cancel_->setEnabled(session_->state() == Session::State::Reading);
    csv_->setEnabled(filter_->rowCount() > 0);
    previous_->setEnabled(review && first > 1);
    next_->setEnabled(review && last && last < total);
    statusBar()->showMessage(session_->status());
}

void MainWindow::showSelectedPacket()
{
    const auto selection = table_->selectionModel()->selectedRows();
    if (selection.isEmpty()) {
        details_->setText(tr("Ayrıntıları görmek için bir paket seçin."));
        return;
    }
    const auto index = filter_->mapToSource(selection.constFirst());
    const auto &packet = session_->model().packet(index.row());
    auto text = tr("Çerçeve %1 · %2\n%3\n\n%4\n\n%5 → %6\n%7 bayt")
        .arg(packet.frame).arg(protocolLabel(packet.primary), timeLabel(packet.epochNanoseconds),
                              protocolExplanation(packet.primary), packet.source, packet.destination)
        .arg(packet.length);
    if (packet.sourcePort || packet.destinationPort)
        text += tr("\nBağlantı noktaları %1 → %2").arg(packet.sourcePort).arg(packet.destinationPort);
    if (packet.capturedLength < packet.length)
        text += tr("\nYakalanan bölüm %1 bayt.").arg(packet.capturedLength);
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

} // namespace agp
