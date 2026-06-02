//
// IncidentLogger — асинхронная запись инцидентов в sdm_incidents через libpq.
//
// Использует фоновый поток с очередью. INSERT'ы выполняются батчем
// (по одному за раз через PQexecParams) — на нагрузках MVP этого хватает.
// При недоступности БД инциденты буферизуются (до INCIDENT_QUEUE_MAX),
// затем самые старые отбрасываются с warn-логом.
//

#ifndef SDM_INCIDENT_LOGGER_H
#define SDM_INCIDENT_LOGGER_H

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sdm {

struct Incident {
    std::string detected_at_iso;   // ISO8601 UTC
    std::string source_ip;         // CIDR/IP, формат INET
    std::string db_user;
    std::string query_text;
    std::string rule_name;
    std::string verdict;           // "BLOCK" | "ALLOW" (для passive-режима)
};

class IncidentLogger {
public:
    IncidentLogger();
    ~IncidentLogger();

    // Запускает фоновый поток. conninfo — стандартная libpq-строка.
    void start(const std::string& conninfo);
    void stop();

    // Постановка в очередь, не блокирует.
    void enqueue(Incident inc);

    // Получить последние N инцидентов из БД для admin /incidents.
    // Реализовано синхронно (отдельное соединение).
    std::vector<Incident> fetchRecent(const std::string& conninfo, int limit);

private:
    void workerLoop();

    std::string conninfo_;
    std::thread worker_;
    std::atomic<bool> stopping_{false};

    std::mutex              mu_;
    std::condition_variable cv_;
    std::deque<Incident>    queue_;

    static constexpr size_t INCIDENT_QUEUE_MAX = 10000;
};

} // namespace sdm

#endif // SDM_INCIDENT_LOGGER_H
