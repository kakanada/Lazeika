#pragma once
#include "pipe.hpp"
#include <QSslSocket>
#include <QString>

namespace mpx {

class QtPipe : public BytePipe {
public:
    bool connect_host(const QString& host, quint16 port, bool insecure);
    int read_some(uint8_t* buf, int cap, int timeout_ms) override;
    int write_all(const uint8_t* buf, int n) override;
    void close() override;
    QString error() const { return err_; }
    QString peer_ip() const;

private:
    QSslSocket sock_;
    QString err_;
};

}  // namespace mpx
