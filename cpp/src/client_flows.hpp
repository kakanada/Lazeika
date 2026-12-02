#pragma once
// Прокси-потоки клиента: локальный HTTP/SOCKS-прокси на 127.0.0.1:1080,
// поток одного запроса через цепочку (v2 mux и одиночный POST) и счётчики
// трафика для интерфейса.
#include "client_types.hpp"

// Счётчики трафика в байтах: растут в прокси-потоках, читает окно.
extern std::atomic<uint64_t> trafficUp;
extern std::atomic<uint64_t> trafficDown;

// Имя процесса, открывшего локальное соединение (для правил обхода).
QString clientProcessName(QTcpSocket* sock);
// Имя процесса по локальной паре «адрес:порт» из таблицы соединений Windows.
// Нужно TUN-стеку: у него нет сокета, есть только адрес приложения в туннеле
// (10.77.0.2:порт). Адрес — в сетевом порядке, как у ip4_addr_get_u32.
QString processNameByEndpoint(quint32 addr_be, quint16 port, bool udp);
bool ruleMatches(const Rule& rule, const QString& proc, const QString& host);

// Провести один локальный поток через общее соединение цепочки (v2).
// 1 — поток отработал или штатно закрыт; 0 — до отправки кадров не дошли,
// можно откатиться на одиночный POST; -1 — поток оборвался, цепочку надо
// объявить заново.
int runMuxFlow(QTcpSocket* local, const std::shared_ptr<mpx::H2Mux>& pool,
               const std::array<uint8_t, 16>& chain, const mpx::Bytes& sess,
               const QString& target, const QByteArray& pending, int uid);

void startProxy();
