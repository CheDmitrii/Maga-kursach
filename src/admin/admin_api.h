//
// AdminApi — embedded HTTP-сервер на cpp-httplib.
// 4 эндпоинта согласно разделу 8 ТЗ:
//   GET  /api/v1/status
//   GET  /api/v1/stats
//   GET  /api/v1/incidents?limit=N
//   POST /api/v1/mode    { "mode": "enforce"|"passive" }
//
// Авторизация: Bearer-token из конфига.
//

#ifndef SDM_ADMIN_API_H
#define SDM_ADMIN_API_H

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include "../config/config.h"
#include "../logger_db/incident_logger.h"

namespace sdm {

class AdminApi {
public:
    AdminApi(Config& cfg, IncidentLogger& inc);
    ~AdminApi();

    void start();
    void stop();

private:
    void run();

    Config&         cfg_;
    IncidentLogger& inc_;
    std::thread     worker_;
    std::atomic<bool> running_{false};
    std::chrono::steady_clock::time_point started_at_;

    // pImpl, чтобы не тянуть httplib.h в заголовок.
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sdm

#endif // SDM_ADMIN_API_H
