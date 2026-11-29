#include "ui/MainWindow.h"

#include <QApplication>
#include <QLibraryInfo>
#include <QLocale>
#include <QTranslator>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("AğPusula"));
    QLocale::setDefault(QLocale(QLocale::Turkish, QLocale::Turkey));
    QTranslator qtTurkish;
    if (qtTurkish.load(QStringLiteral("qtbase_tr"), QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
        app.installTranslator(&qtTurkish);
    agp::MainWindow window;
    if (app.arguments().size() == 2)
        window.openCapture(app.arguments().at(1));
    window.show();
    return app.exec();
}
