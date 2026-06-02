//
// ProxySession — одна сессия клиент↔upstream PostgreSQL.
//
// Поведение:
//   1. Принимает соединение клиента.
//   2. Открывает соединение к upstream (127.0.0.1:5433).
//   3. Прозрачно проксирует трафик в обе стороны.
//   4. На каждый прибывший от КЛИЕНТА байт пытается побайтно собрать
//      сообщения PG wire-protocol. Сообщения с SQL ('Q', 'P')
//      проходят через SqliDetector ДО форварда.
//   5. При вердикте BLOCK:
//        - формируется ErrorResponse (SQLSTATE 28000) клиенту,
//        - сессия закрывается с двух сторон,
//        - регистрируется инцидент.
//
// StartupMessage не имеет байта типа — обрабатывается как «proxy as is»
// до тех пор, пока не будет получен первый «нормальный» message с type-байтом.
//

#ifndef SDM_PROXY_SESSION_H
#define SDM_PROXY_SESSION_H

#include <boost/asio.hpp>

#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "../detect/sqli/SqliDetection.h"
#include "../logger_db/incident_logger.h"
#include "../config/config.h"

namespace sdm {

namespace asio = boost::asio;
using tcp = asio::ip::tcp;

class ProxySession : public std::enable_shared_from_this<ProxySession> {
public:
    ProxySession(tcp::socket client,
                 asio::io_context& io,
                 const Config& cfg,
                 IncidentLogger& incidents);

    void start();

private:
    void connectUpstream();
    void readFromClient();
    void readFromUpstream();
    void writeToUpstream(std::vector<uint8_t> data);
    void writeToClient(std::vector<uint8_t> data);

    // Возвращает true если можно форвардить, false если уже отправили ошибку.
    bool inspectClientData(const uint8_t* data, size_t n);

    // Анализирует одно сообщение, при необходимости отправляет ошибку клиенту.
    bool processOneMessage(const uint8_t* msg_begin, size_t msg_size);

    void sendErrorAndClose(const std::string& sqlstate,
                           const std::string& message,
                           const std::string& matched_rule,
                           const std::string& sql);

    void closeAll();

    tcp::socket            client_;
    tcp::socket            upstream_;
    asio::io_context&      io_;
    const Config&          cfg_;
    IncidentLogger&        incidents_;

    SqliDetection          detector_;

    // Буфер незаконченных байт client→proxy для re-assembly PG messages.
    std::vector<uint8_t>   pending_;
    // Прошёл ли клиент стадию StartupMessage (после неё начинаются typed-сообщения).
    bool                   startup_done_{false};

    std::array<uint8_t, 16 * 1024> client_buf_{};
    std::array<uint8_t, 16 * 1024> upstream_buf_{};

    std::atomic<bool>      closed_{false};
    std::string            client_ip_;
};

} // namespace sdm

#endif // SDM_PROXY_SESSION_H
