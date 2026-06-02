//
// Атомарные счётчики для отдачи в /api/v1/stats.
//

#ifndef SDM_METRICS_H
#define SDM_METRICS_H

#include <atomic>
#include <map>
#include <mutex>
#include <string>

namespace sdm {

class Metrics {
public:
    static Metrics& instance();

    void onAllowed();
    void onBlocked(const std::string& rule);

    uint64_t total()    const { return total_.load();   }
    uint64_t allowed()  const { return allowed_.load(); }
    uint64_t blocked()  const { return blocked_.load(); }

    // Снимок по правилам — для admin endpoint.
    std::map<std::string, uint64_t> byRule() const;

private:
    Metrics() = default;

    std::atomic<uint64_t> total_  {0};
    std::atomic<uint64_t> allowed_{0};
    std::atomic<uint64_t> blocked_{0};

    mutable std::mutex                    rule_mu_;
    std::map<std::string, uint64_t>       by_rule_;
};

} // namespace sdm

#endif // SDM_METRICS_H
