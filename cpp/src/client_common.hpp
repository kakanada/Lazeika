#pragma once
// Общие заголовки Windows-клиента «Лазейки».
//
// Один раз подключает внешние зависимости (проектные модули MPX1, Qt, STL и
// Win32) в том же порядке, в котором они подключались в собранном из одного
// файла клиенте: сначала проектные, потом Qt, потом STL, и только затем
// Winsock/Windows. Порядок важен: winsock2.h обязан идти до windows.h, иначе
// wininet/iphlpapi подтянут winsock.h, и таблицы IP Helper версии 2
// (GetIfTable2/GetIpForwardTable2) останутся недоступны.
//
// Версия сборки (app_version.h) сюда намеренно не входит: её подключает только
// client_version.cpp, иначе каждый пересбор версии пересобирал бы все модули.

#include "crypto.hpp"
#include "h2client.hpp"
#include "json.hpp"
#include "qtpipe.hpp"
#include "tun_helper.hpp"
#include "tun_stack.hpp"
#include "wire.hpp"

#include <QApplication>
#include <QClipboard>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHeaderView>
#include <QIcon>
#include <QMessageBox>
#include <QPixmap>
#include <QTableWidget>
#include <QTimer>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QInputDialog>
#include <QSettings>
#include <QDialogButtonBox>
#include <QCloseEvent>
#include <QMenu>
#include <QSystemTrayIcon>
#include <QCursor>
#include <QAction>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QSignalBlocker>
#include <QTimeZone>
#include <QSpinBox>
#include <QStyle>
#include <QTabWidget>
#include <QTextCursor>
#include <QThread>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>
#include <QProcess>
#include <QFileInfo>
#include <QHostAddress>
#include <QHostInfo>
#include <QNetworkInformation>
#include <QNetworkProxy>
#include <QElapsedTimer>
#include <QPainter>
#include <QPainterPath>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QSslCipher>
#include <QSslEllipticCurve>
#include <QSaveFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QWheelEvent>
#include <QtMath>
#include <QHash>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <thread>
#include <atomic>
#include <mutex>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shellapi.h>
#include <tcpmib.h>
#include <tlhelp32.h>
#endif
