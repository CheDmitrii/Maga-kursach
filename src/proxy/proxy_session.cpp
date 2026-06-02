#include "proxy_session.h"

#include "../pg/pg_protocol.h"
#include "../utils/logger.h"
#include "../metrics/metrics.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace sdm {namespace {
        std::string iso_now_utc() {
            using namespace std::chrono;
            auto tp = system_clock::now();
            auto t = system_clock::to_time_t(tp);
            std::tm tm{};
            gmtime_r(&t, &tm);
            std::ostringstream os;
            os << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
            return os.str();
        }

        // Возвращает либо null, либо длину StartupMessage в начале буфера.
        // StartupMessage: int32 length (включая себя) + int32 protocol/version + key/value\0\0
        size_t startup_message_size(const std::vector<uint8_t>& buf) {
            if (buf.size() < 8) return 0;
            uint32_t len = (uint32_t(buf[0]) << 24) | (uint32_t(buf[1]) << 16) |
                (uint32_t(buf[2]) << 8) | uint32_t(buf[3]);
            if (len < 8 || len > 1024 * 1024) return 0;
            if (buf.size() < len) return 0;
            return len;
        }

        bool is_ssl_or_gss_request(const std::vector<uint8_t>& buf) {
            if (buf.size() < 8) return false;
            uint32_t len = (uint32_t(buf[0]) << 24) | (uint32_t(buf[1]) << 16) |
                (uint32_t(buf[2]) << 8) | uint32_t(buf[3]);
            if (len != 8) return false;
            uint32_t magic = (uint32_t(buf[4]) << 24) | (uint32_t(buf[5]) << 16) |
                (uint32_t(buf[6]) << 8) | uint32_t(buf[7]);
            return magic == 80877103u || magic == 80877104u;
        }
    } // anonymous namespace

    ProxySession::ProxySession(tcp::socket client,
                               asio::io_context& io,
                               const Config& cfg,
                               IncidentLogger& incidents)
        : client_(std::move(client)),
          upstream_(io),
          io_(io),
          cfg_(cfg),
          incidents_(incidents) {
        boost::system::error_code ec;
        auto ep = client_.remote_endpoint(ec);
        if (!ec) client_ip_ = ep.address().to_string();
    }

    void ProxySession::start() {
        connectUpstream();
    }

    void ProxySession::connectUpstream() {
        tcp::endpoint up_ep(asio::ip::make_address(cfg_.upstream_host), cfg_.upstream_port);
        auto self = shared_from_this();
        upstream_.async_connect(up_ep, [this, self](const boost::system::error_code& ec) {
            if (ec) {
                logger::getLogger().error("upstream connect failed: " + ec.message());
                // fail-closed: отдаём клиенту ошибку и закрываем.
                auto err = PgProtocolParser::buildErrorResponse(
                    "08006", "SDM proxy: upstream PostgreSQL is unavailable");
                writeToClient(std::move(err));
                closeAll();
                return;
            }
            readFromClient();
            readFromUpstream();
        });
    }

    void ProxySession::readFromClient() {
        if (closed_) return;
        auto self = shared_from_this();
        client_.async_read_some(asio::buffer(client_buf_),
                                [this, self](const boost::system::error_code& ec, size_t n) {
                                    if (ec) {
                                        closeAll();
                                        return;
                                    }
                                    if (!inspectClientData(client_buf_.data(), n)) {
                                        // BLOCK уже произошёл, не форвардим.
                                        return;
                                    }
                                    readFromClient();
                                });
    }

    void ProxySession::readFromUpstream() {
        if (closed_) return;
        auto self = shared_from_this();
        upstream_.async_read_some(asio::buffer(upstream_buf_),
                                  [this, self](const boost::system::error_code& ec, size_t n) {
                                      if (ec) {
                                          closeAll();
                                          return;
                                      }
                                      // Upstream → client: проксируем как есть.
                                      std::vector<uint8_t> chunk(upstream_buf_.data(), upstream_buf_.data() + n);
                                      writeToClient(std::move(chunk));
                                      readFromUpstream();
                                  });
    }

    bool ProxySession::inspectClientData(const uint8_t* data, size_t n) {
        pending_.insert(pending_.end(), data, data + n);

        // Стадия StartupMessage — не анализируем, просто ждём, пока он целиком
        // придёт и проксируем дальше.
        if (!startup_done_) {
            if (is_ssl_or_gss_request(pending_)) {
                pending_.erase(pending_.begin(), pending_.begin() + 8);
                writeToClient(std::vector<uint8_t>{'N'});
            }
            size_t sz = startup_message_size(pending_);
            if (sz == 0) {
                // ещё нет полного startup — ждём следующего read.
                return true;
            }
            std::vector<uint8_t> startup(pending_.begin(), pending_.begin() + sz);
            pending_.erase(pending_.begin(), pending_.begin() + sz);
            writeToUpstream(std::move(startup));
            startup_done_ = true;
        }

        // Теперь обрабатываем typed-сообщения.
        PgProtocolParser parser;
        for (;;) {
            size_t consumed = 0;
            auto msg = parser.tryParse(pending_.data(), pending_.size(), consumed);
            if (!msg.has_value()) break; // ждём ещё данных

            // Перед тем, как двигать буфер, скопируем сырые байты сообщения,
            // чтобы либо переслать их upstream, либо отбросить.
            std::vector<uint8_t> raw(pending_.begin(), pending_.begin() + consumed);

            bool allow = processOneMessage(raw.data(), raw.size());
            pending_.erase(pending_.begin(), pending_.begin() + consumed);

            if (!allow) {
                // BLOCK: остальные байты в pending_ игнорируем, сессию закрываем.
                return false;
            }
            writeToUpstream(std::move(raw));

            if (pending_.empty()) break;
        }
        return true;
    }

    bool ProxySession::processOneMessage(const uint8_t* msg_begin, size_t msg_size) {
        PgMessage msg;
        msg.type = static_cast<char>(msg_begin[0]);
        msg.length = (uint32_t(msg_begin[1]) << 24) | (uint32_t(msg_begin[2]) << 16) |
            (uint32_t(msg_begin[3]) << 8) | uint32_t(msg_begin[4]);
        msg.payload.assign(msg_begin + 5, msg_begin + msg_size);

        auto sql_opt = PgProtocolParser::extractSql(msg);
        if (!sql_opt.has_value() || sql_opt->empty()) {
            // Не сообщение с SQL — пропускаем без анализа.
            return true;
        }
        const std::string& sql = *sql_opt;

        auto verdict = detector_.analyze(sql);
        if (verdict.verdict == Verdict::Allow) {
            Metrics::instance().onAllowed();
            return true;
        }

        // Block path.
        Metrics::instance().onBlocked(verdict.matched_rule);

        // passive-режим: логируем, но пропускаем.
        if (cfg_.mode.load() == Mode::Passive) {
            Incident inc;
            inc.detected_at_iso = iso_now_utc();
            inc.source_ip = client_ip_;
            inc.db_user = "";
            inc.query_text = sql;
            inc.rule_name = verdict.matched_rule;
            inc.verdict = "ALLOW"; // passive — не блокируем
            incidents_.enqueue(std::move(inc));
            logger::getLogger().warn("PASSIVE: " + verdict.matched_rule + " — " + verdict.reason);
            return true;
        }

        // enforce: отдаём ErrorResponse и закрываем.
        sendErrorAndClose("28000",
                          "SDM blocked: " + verdict.matched_rule + " — " + verdict.reason,
                          verdict.matched_rule,
                          sql);
        return false;
    }

    void ProxySession::sendErrorAndClose(const std::string& sqlstate,
                                         const std::string& message,
                                         const std::string& matched_rule,
                                         const std::string& sql) {
        Incident inc;
        inc.detected_at_iso = iso_now_utc();
        inc.source_ip = client_ip_;
        inc.db_user = "";
        inc.query_text = sql;
        inc.rule_name = matched_rule;
        inc.verdict = "BLOCK";
        incidents_.enqueue(std::move(inc));

        logger::getLogger().warn("BLOCK [" + matched_rule + "] from " + client_ip_ + ": " + sql);

        auto err = PgProtocolParser::buildErrorResponse(sqlstate, message);
        writeToClient(std::move(err));
        closeAll();
    }

    void ProxySession::writeToUpstream(std::vector<uint8_t> data) {
        if (closed_) return;
        auto self = shared_from_this();
        auto buf = std::make_shared<std::vector<uint8_t>>(std::move(data));
        asio::async_write(upstream_, asio::buffer(*buf),
                          [this, self, buf](const boost::system::error_code& ec, size_t) {
                              if (ec) closeAll();
                          });
    }

    void ProxySession::writeToClient(std::vector<uint8_t> data) {
        if (!client_.is_open()) return;
        auto self = shared_from_this();
        auto buf = std::make_shared<std::vector<uint8_t>>(std::move(data));
        asio::async_write(client_, asio::buffer(*buf),
                          [this, self, buf](const boost::system::error_code& ec, size_t) {
                              if (ec) closeAll();
                          });
    }

    void ProxySession::closeAll() {
        if (closed_.exchange(true)) return;
        boost::system::error_code ec;
        client_.shutdown(tcp::socket::shutdown_both, ec);
        client_.close(ec);
        upstream_.shutdown(tcp::socket::shutdown_both, ec);
        upstream_.close(ec);
    }
} // namespace sdm
