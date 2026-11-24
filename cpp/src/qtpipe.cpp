#include "qtpipe.hpp"
#include <QHostAddress>
#include <QNetworkProxy>
#include <QSslConfiguration>

namespace mpx {

bool QtPipe::connect_host(const QString& host, quint16 port, bool insecure) {
    QSslConfiguration conf = QSslConfiguration::defaultConfiguration();
    conf.setProtocol(QSsl::SecureProtocols);
    conf.setAllowedNextProtocols({QByteArrayLiteral("h2")});
    if (insecure) conf.setPeerVerifyMode(QSslSocket::VerifyNone);
    sock_.setProxy(QNetworkProxy::NoProxy);
    sock_.setSslConfiguration(conf);
    sock_.connectToHostEncrypted(host, port);
    if (!sock_.waitForEncrypted(12000)) {
        err_ = sock_.errorString();
        return false;
    }
    return true;
}

int QtPipe::read_some(uint8_t* buf, int cap, int timeout_ms) {
    if (sock_.bytesAvailable() <= 0 && !sock_.waitForReadyRead(timeout_ms)) {
        return sock_.state() == QAbstractSocket::ConnectedState ? 0 : -1;
    }
    return (int)sock_.read(reinterpret_cast<char*>(buf), cap);
}

int QtPipe::write_all(const uint8_t* buf, int n) {
    int off = 0;
    while (off < n) {
        qint64 w = sock_.write(reinterpret_cast<const char*>(buf + off), n - off);
        if (w < 0) return -1;
        if (!sock_.waitForBytesWritten(8000)) return -1;
        off += (int)w;
    }
    return n;
}

void QtPipe::close() { sock_.disconnectFromHost(); }

QString QtPipe::peer_ip() const {
    QHostAddress a = sock_.peerAddress();
    if (a.isNull()) return {};
    if (a.protocol() == QAbstractSocket::IPv4Protocol) return a.toString();
    bool ok = false;
    quint32 v4 = a.toIPv4Address(&ok);
    if (ok) return QHostAddress(v4).toString();
    return a.toString();
}

}  // namespace mpx
