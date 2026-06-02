#include "incident_logger.h"
#include "../utils/logger.h"

#include <libpq-fe.h>

#include <chrono>

namespace sdm {

IncidentLogger::IncidentLogger() = default;

IncidentLogger::~IncidentLogger() {
    stop();
}

void IncidentLogger::start(const std::string& conninfo) {
    if (worker_.joinable()) return;
    conninfo_ = conninfo;
    stopping_ = false;
    worker_   = std::thread(&IncidentLogger::workerLoop, this);
}

void IncidentLogger::stop() {
    if (!worker_.joinable()) return;
    {
        std::lock_guard<std::mutex> g(mu_);
        stopping_ = true;
    }
    cv_.notify_all();
    worker_.join();
}

void IncidentLogger::enqueue(Incident inc) {
    {
        std::lock_guard<std::mutex> g(mu_);
        if (queue_.size() >= INCIDENT_QUEUE_MAX) {
            // FIFO eviction.
            queue_.pop_front();
            logger::getLogger().warn("incident queue overflow, dropping oldest");
        }
        queue_.push_back(std::move(inc));
    }
    cv_.notify_one();
}

void IncidentLogger::workerLoop() {
    PGconn* conn = nullptr;
    auto connect = [&]() {
        if (conn) PQfinish(conn);
        conn = PQconnectdb(conninfo_.c_str());
        if (PQstatus(conn) != CONNECTION_OK) {
            logger::getLogger().error(std::string("incident_logger libpq: ") + PQerrorMessage(conn));
            PQfinish(conn);
            conn = nullptr;
        }
    };
    connect();

    const char* sql =
        "INSERT INTO sdm_incidents "
        "(detected_at, source_ip, db_user, query_text, rule_name, verdict) "
        "VALUES (COALESCE($1::timestamp, NOW()), $2::inet, $3, $4, $5, $6)";

    while (true) {
        Incident inc;
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [&]() { return stopping_ || !queue_.empty(); });
            if (stopping_ && queue_.empty()) break;
            inc = std::move(queue_.front());
            queue_.pop_front();
        }

        if (!conn) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            connect();
            if (!conn) {
                // повторим попытку позже — кладём обратно (в голову не нужно — пусть в хвост)
                std::lock_guard<std::mutex> g(mu_);
                queue_.push_back(std::move(inc));
                continue;
            }
        }

        const char* paramValues[6] = {
            inc.detected_at_iso.empty() ? nullptr : inc.detected_at_iso.c_str(),
            inc.source_ip.empty()       ? nullptr : inc.source_ip.c_str(),
            inc.db_user.c_str(),
            inc.query_text.c_str(),
            inc.rule_name.c_str(),
            inc.verdict.c_str(),
        };

        PGresult* res = PQexecParams(conn, sql, 6, nullptr, paramValues, nullptr, nullptr, 0);
        if (PQresultStatus(res) != PGRES_COMMAND_OK) {
            logger::getLogger().error(std::string("incident insert failed: ") + PQerrorMessage(conn));
            PQclear(res);
            // переподключимся при следующей итерации
            PQfinish(conn);
            conn = nullptr;
        } else {
            PQclear(res);
        }
    }

    if (conn) PQfinish(conn);
}

std::vector<Incident> IncidentLogger::fetchRecent(const std::string& conninfo, int limit) {
    std::vector<Incident> out;
    if (limit <= 0) return out;
    if (limit > 1000) limit = 1000;

    PGconn* conn = PQconnectdb(conninfo.c_str());
    if (PQstatus(conn) != CONNECTION_OK) {
        logger::getLogger().error(std::string("fetchRecent libpq: ") + PQerrorMessage(conn));
        PQfinish(conn);
        return out;
    }

    std::string lim = std::to_string(limit);
    const char* p[1] = { lim.c_str() };

    PGresult* r = PQexecParams(conn,
        "SELECT id, detected_at, host(source_ip), db_user, query_text, rule_name, verdict "
        "FROM sdm_incidents ORDER BY id DESC LIMIT $1::int",
        1, nullptr, p, nullptr, nullptr, 0);

    if (PQresultStatus(r) == PGRES_TUPLES_OK) {
        int rows = PQntuples(r);
        out.reserve(rows);
        for (int i = 0; i < rows; ++i) {
            Incident inc;
            inc.detected_at_iso = PQgetisnull(r, i, 1) ? "" : PQgetvalue(r, i, 1);
            inc.source_ip       = PQgetisnull(r, i, 2) ? "" : PQgetvalue(r, i, 2);
            inc.db_user         = PQgetisnull(r, i, 3) ? "" : PQgetvalue(r, i, 3);
            inc.query_text      = PQgetisnull(r, i, 4) ? "" : PQgetvalue(r, i, 4);
            inc.rule_name       = PQgetisnull(r, i, 5) ? "" : PQgetvalue(r, i, 5);
            inc.verdict         = PQgetisnull(r, i, 6) ? "" : PQgetvalue(r, i, 6);
            out.push_back(std::move(inc));
        }
    } else {
        logger::getLogger().error(std::string("fetchRecent failed: ") + PQerrorMessage(conn));
    }
    PQclear(r);
    PQfinish(conn);
    return out;
}

} // namespace sdm
