// Точка входа Windows-клиента «Лазейки».
//
// Здесь только разбор режимов командной строки и передача управления модулям:
//   --proxy-guard <pid>  — сторож системного прокси (запускается клиентом);
//                          после pid идёт метка --restart-args (значит, что
//                          это окно и его надо поднимать после аварии) и сами
//                          аргументы запуска;
//   --restore-proxy      — тихо вернуть прокси и время по снимкам и выйти
//                          (крючок RunOnce на случай аварийного завершения);
//   --console            — без окна: локальный прокси, API и объявление;
//   --connect            — сразу подключиться (для обычного запуска с окном);
//   --tun-on             — авто-включение TUN через 20 секунд.
//
// Логика — в client_*.cpp, главное окно и виджеты — в client_ui.cpp.

#include "client_common.hpp"

#include "client_api.hpp"
#include "client_chains.hpp"
#include "client_flows.hpp"
#include "client_log.hpp"
#include "client_mask.hpp"
#include "client_settings.hpp"
#include "client_sysproxy.hpp"
#include "client_tun.hpp"
#include "client_ui.hpp"

int main(int argc, char** argv) {
    bool console = false;
    bool restoreProxy = false;
    bool tunOn = false;
    unsigned long guardPid = 0;
    QStringList guardRestartArgs;
    bool guardCanRestart = false;
    for (int i = 1; i < argc; i++) {
        QString a = QString::fromLocal8Bit(argv[i]);
        if (a == "--console") console = true;
        if (a == "--restore-proxy") restoreProxy = true;
        if (a == "--tun-on") tunOn = true;
        if (a == "--proxy-guard" && i + 1 < argc) {
            guardPid = QString::fromLocal8Bit(argv[++i]).toULong();
            // Всё, что идёт после pid, — признаки перезапуска. Разбор
            // закончен: остальные режимы сюда не примешиваются.
            guardRestartArgs.clear();
            guardCanRestart = false;
            for (int k = i + 1; k < argc; k++) {
                const QString rest = QString::fromLocal8Bit(argv[k]);
                // Метка ставится окном даже при пустом списке аргументов:
                // без неё сторож не отличил бы окно от консольного режима.
                if (rest == "--restart-args") { guardCanRestart = true; continue; }
                guardRestartArgs << rest;
            }
            break;
        }
    }
#ifdef _WIN32
    // Сторож, восстановление по снимку и тихий режим работают с Qt (QFile,
    // QDir, QStandardPaths, QSettings), поэтому QCoreApplication создаётся до
    // первого такого вызова. Без него applicationFilePath() пуст, а пути
    // QStandardPaths считаются от неустановленного приложения.
    if (guardPid) {
        QCoreApplication::setOrganizationName("myproxy");
        QCoreApplication::setApplicationName("myproxy");
        QCoreApplication app(argc, argv);
        return proxyGuard(guardPid, guardRestartArgs, guardCanRestart);
    }
    if (restoreProxy) {
        // Тихий режим для RunOnce: только вернуть прокси по снимку и выйти.
        // Ни окна, ни локального прокси, ни цепочек, ни сети не поднимаем.
        QCoreApplication::setOrganizationName("myproxy");
        QCoreApplication::setApplicationName("myproxy");
        QCoreApplication app(argc, argv);
        repairCaptureProxy();
        restoreSavedTime();
        return 0;
    }
#endif
    if (console) {
        QCoreApplication::setOrganizationName("myproxy");
        QCoreApplication::setApplicationName("myproxy");
        QCoreApplication app(argc, argv);
        QNetworkProxy::setApplicationProxy(QNetworkProxy::NoProxy);
#ifdef _WIN32
        // Если прошлый запуск оборвался и в реестре остался наш мёртвый прокси,
        // вернуть прежнее состояние по снимку. Чужой прокси не трогаем, поэтому
        // в обычном выключенном состоянии старт реестр не меняет. Проверки
        // идут после создания приложения: они работают с Qt.
        repairCaptureProxy();
        restoreSavedTime();
#endif
        static State state;
        S = &state;
        load_state();
        state.enabled = true;
        startLocalApi();
        startProxy();
#ifdef _WIN32
        if (installCaptureProxy()) syncRegionTime(true);
        else state.enabled = false;
        undoFirefoxOverride();
        watchNetwork();
#endif
        if (QNetworkInformation::loadDefaultBackend()) {
            if (auto* net = QNetworkInformation::instance())
                QObject::connect(net, &QNetworkInformation::reachabilityChanged, &app, [](auto) { noteNetworkChange(); });
        }
        AnnThread ann;
        ann.start();
        if (qEnvironmentVariableIsSet("LZ_DNS_PROBE")) tunDnsProbeStart();
        return app.exec();
    }
    return runGuiClient(argc, argv, tunOn);
}
