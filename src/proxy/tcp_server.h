//
// TcpServer — boost::asio acceptor для входящих PG-клиентов.
//

#ifndef SDM_TCP_SERVER_H
#define SDM_TCP_SERVER_H

#include <boost/asio.hpp>

#include "../config/config.h"
#include "../logger_db/incident_logger.h"

namespace sdm {

namespace asio = boost::asio;
using tcp = asio::ip::tcp;

class TcpServer {
public:
    TcpServer(asio::io_context& io, const Config& cfg, IncidentLogger& inc);
    void start();

private:
    void doAccept();

    asio::io_context& io_;
    const Config&     cfg_;
    IncidentLogger&   inc_;
    tcp::acceptor     acceptor_;
};

} // namespace sdm

#endif // SDM_TCP_SERVER_H
