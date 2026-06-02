#include "tcp_server.h"
#include "proxy_session.h"
#include "../utils/logger.h"

namespace sdm {

TcpServer::TcpServer(asio::io_context& io, const Config& cfg, IncidentLogger& inc)
    : io_(io), cfg_(cfg), inc_(inc),
      acceptor_(io,
                tcp::endpoint(asio::ip::make_address(cfg.proxy_listen_host),
                              cfg.proxy_listen_port)) {}

void TcpServer::start() {
    logger::getLogger().info(
        "sdm proxy listening on " + cfg_.proxy_listen_host + ":" +
        std::to_string(cfg_.proxy_listen_port) +
        " → upstream " + cfg_.upstream_host + ":" + std::to_string(cfg_.upstream_port));
    doAccept();
}

void TcpServer::doAccept() {
    acceptor_.async_accept(
        [this](const boost::system::error_code& ec, tcp::socket sock) {
            if (!ec) {
                std::make_shared<ProxySession>(std::move(sock), io_, cfg_, inc_)->start();
            } else {
                logger::getLogger().error("accept error: " + ec.message());
            }
            doAccept();
        });
}

} // namespace sdm
