//
// Точка входа sdm_proxy.
// Запускается с одним аргументом --config /etc/sdm/sdm.yaml.
//

#include <csignal>
#include <iostream>
#include <fstream>
#include <string>
#include <thread>

#include <boost/asio.hpp>

#include "config/config.h"
#include "logger_db/incident_logger.h"
#include "proxy/tcp_server.h"
#include "admin/admin_api.h"
#include "utils/logger.h"

namespace {

std::string parseConfigArg(int argc, char** argv) {
    for (int i = 1; i + 1 < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" || a == "-c") {
            return argv[i + 1];
        }
    }
    return "/etc/sdm/sdm.yaml";
}

void applyLogLevel(const std::string& lvl) {
    auto& l = sdm::logger::getLogger();
    if      (lvl == "trace") l.setLevel(sdm::LogLevel::Trace);
    else if (lvl == "debug") l.setLevel(sdm::LogLevel::Debug);
    else if (lvl == "info")  l.setLevel(sdm::LogLevel::Info);
    else if (lvl == "warn")  l.setLevel(sdm::LogLevel::Warn);
    else if (lvl == "error") l.setLevel(sdm::LogLevel::Error);
}

// Глобально, чтобы был доступ из обработчика сигнала.
boost::asio::io_context* g_io = nullptr;
sdm::AdminApi*           g_admin = nullptr;
sdm::IncidentLogger*     g_inc   = nullptr;
std::ofstream*           g_log_file = nullptr;

void handle_signal(int) {
    if (g_admin) g_admin->stop();
    if (g_io)    g_io->stop();
}

} // anonymous namespace

int main(int argc, char** argv) {
    std::string cfg_path = parseConfigArg(argc, argv);

    sdm::Config cfg;
    try {
        cfg = sdm::loadConfig(cfg_path);
    } catch (const std::exception& e) {
        std::cerr << "config error: " << e.what() << '\n';
        return 1;
    }
    applyLogLevel(cfg.log_level);

    // Опционально — направляем лог в файл, если задан.
    std::ofstream log_file;
    if (!cfg.log_file.empty()) {
        log_file.open(cfg.log_file, std::ios::app);
        if (log_file.is_open()) {
            sdm::logger::getLogger().setStream(log_file);
            g_log_file = &log_file;
        }
    }

    sdm::logger::getLogger().info("sdm_proxy starting, config=" + cfg_path);

    sdm::IncidentLogger incidents;
    incidents.start(cfg.incidents_conninfo);
    g_inc = &incidents;

    sdm::AdminApi admin(cfg, incidents);
    admin.start();
    g_admin = &admin;

    boost::asio::io_context io;
    g_io = &io;

    std::signal(SIGINT,  handle_signal);
    std::signal(SIGTERM, handle_signal);

    sdm::TcpServer server(io, cfg, incidents);
    try {
        server.start();
    } catch (const std::exception& e) {
        sdm::logger::getLogger().error(std::string("listen failed: ") + e.what());
        return 2;
    }

    io.run();

    admin.stop();
    incidents.stop();
    sdm::logger::getLogger().info("sdm_proxy stopped");
    return 0;
}
