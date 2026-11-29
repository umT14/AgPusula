#include "ui/MainWindow.h"

#include <QApplication>
#include <QLibraryInfo>
#include <QLocale>
#include <QStyleHints>
#include <QTranslator>
#include <cstdio>
#ifdef Q_OS_UNIX
#include <unistd.h>
#endif

int main(int argc, char *argv[])
{
#ifdef Q_OS_UNIX
    if (::geteuid() == 0) {
        std::fputs("AğPusula’yı normal kullanıcı hesabınızla başlatın.\n", stderr);
        return 1;
    }
#endif
    QApplication app(argc, argv);
    app.setStyle(QStringLiteral("Fusion"));
    app.styleHints()->setTabFocusBehavior(Qt::TabFocusAllControls);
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
