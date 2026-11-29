#include "ui/MainWindow.h"

#include "model/PacketTableModel.h"

#include <QHeaderView>
#include <QStatusBar>
#include <QTableView>

namespace agp {

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent)
{
    setWindowTitle(tr("AğPusula"));
    resize(1050, 640);
    auto *table = new QTableView(this);
    table->setObjectName(QStringLiteral("packetTable"));
    auto *model = new PacketTableModel(table);
    table->setModel(model);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->horizontalHeader()->setStretchLastSection(true);
    table->verticalHeader()->hide();
    setCentralWidget(table);

    constexpr qint64 start = 1735689600000000000;
    const auto client = QStringLiteral("192.0.2.10");
    const auto server = QStringLiteral("198.51.100.53");
    model->append({
        {1, start, client, server, Protocol::Dns | Protocol::Udp, Protocol::Dns,
         70, 70, tr("DNS sorgusu · ornek.test")},
        {2, start + 1000000000, client, server, Protocol::Http | Protocol::Tcp, Protocol::Http,
         92, 92, tr("HTTP isteği")},
        {3, start + 2000000000, client, server, Protocol::Tls | Protocol::Tcp, Protocol::Tls,
         106, 106, tr("TLS bağlantı başlangıcı")},
        {4, start + 3000000000, client, server, Protocol::Icmp, Protocol::Icmp,
         46, 46, tr("ICMP yankı isteği")},
        {5, start + 4000000000, client, server, Protocol::Tcp, Protocol::Tcp,
         54, 54, tr("TCP bağlantı isteği")},
        {6, start + 5000000000, client, server, Protocol::Udp, Protocol::Udp,
         45, 45, tr("UDP veri paketi")},
        {7, start + 6000000000, QStringLiteral("02:00:00:00:00:01"),
         QStringLiteral("02:00:00:00:00:02"), {}, Protocol::Other, 42, 42, tr("ARP isteği")}
    });
    statusBar()->showMessage(tr("Örnek paketler · %1 çerçeve").arg(model->rowCount()));
}

} // namespace agp
