#include "ui/MainWindow.h"

#include <QApplication>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("AğPusula"));
    agp::MainWindow window;
    window.show();
    return app.exec();
}
