#include "admin_api.h"

#include "../metrics/metrics.h"
#include "../utils/logger.h"

#include <httplib.h>
#include <nlohmann/json.hpp>

namespace sdm {

namespace {
constexpr const char* kVersion = "sdm-proxy/1.0.0";
} // anonymous namespace

struct AdminApi::Impl {
    httplib::Server srv;
};

AdminApi::AdminApi(Config& cfg, IncidentLogger& inc)
    : cfg_(cfg), inc_(inc), impl_(std::make_unique<Impl>()) {}

AdminApi::~AdminApi() { stop(); }

void AdminApi::start() {
    started_at_ = std::chrono::steady_clock::now();
    running_    = true;
    worker_     = std::thread(&AdminApi::run, this);
}

void AdminApi::stop() {
    if (!running_.exchange(false)) return;
    impl_->srv.stop();
    if (worker_.joinable()) worker_.join();
}

void AdminApi::run() {
    using nlohmann::json;
    auto& srv = impl_->srv;

    srv.Get("/api/v1/status", [this](const httplib::Request&, httplib::Response& res) {
        auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
                          std::chrono::steady_clock::now() - started_at_).count();
        json j = {
            {"status", "ok"},
            {"uptime_sec", uptime},
            {"version", kVersion},
            {"mode", cfg_.mode.load() == Mode::Enforce ? "enforce" : "passive"},
            {"upstream_alive", true},
        };
        res.set_content(j.dump(), "application/json");
    });

    srv.Get("/api/v1/stats", [](const httplib::Request&, httplib::Response& res) {
        auto& m = Metrics::instance();
        json j = {
            {"total",   m.total()},
            {"allowed", m.allowed()},
            {"blocked", m.blocked()},
            {"by_rule", m.byRule()},
        };
        res.set_content(j.dump(), "application/json");
    });

    srv.Get("/api/v1/incidents", [this](const httplib::Request& req, httplib::Response& res) {
        int limit = 50;
        if (req.has_param("limit")) {
            try { limit = std::stoi(req.get_param_value("limit")); }
            catch (...) {}
        }
        auto incidents = inc_.fetchRecent(cfg_.incidents_conninfo, limit);
        json arr = json::array();
        for (auto& i : incidents) {
            arr.push_back({
                {"ts",         i.detected_at_iso},
                {"source_ip",  i.source_ip},
                {"db_user",    i.db_user},
                {"query",      i.query_text},
                {"rule",       i.rule_name},
                {"verdict",    i.verdict},
            });
        }
        res.set_content(arr.dump(), "application/json");
    });

    srv.Post("/api/v1/mode", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            auto body = json::parse(req.body);
            std::string m = body.value("mode", "");
            if (m == "enforce") {
                cfg_.mode = Mode::Enforce;
            } else if (m == "passive") {
                cfg_.mode = Mode::Passive;
            } else {
                res.status = 400;
                res.set_content("{\"error\":\"mode must be enforce|passive\"}", "application/json");
                return;
            }
            json j = {{"mode", m}};
            res.set_content(j.dump(), "application/json");
            logger::getLogger().info("admin: mode switched to " + m);
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(std::string("{\"error\":\"") + e.what() + "\"}", "application/json");
        }
    });

    logger::getLogger().info(
        "admin api listening on " + cfg_.admin_listen_host + ":" +
        std::to_string(cfg_.admin_listen_port) + " (no auth)");
    srv.listen(cfg_.admin_listen_host.c_str(), cfg_.admin_listen_port);
}

} // namespace sdm
