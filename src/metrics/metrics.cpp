#include "metrics.h"

namespace sdm {

Metrics& Metrics::instance() {
    static Metrics m;
    return m;
}

void Metrics::onAllowed() {
    total_.fetch_add(1, std::memory_order_relaxed);
    allowed_.fetch_add(1, std::memory_order_relaxed);
}

void Metrics::onBlocked(const std::string& rule) {
    total_.fetch_add(1, std::memory_order_relaxed);
    blocked_.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> g(rule_mu_);
    ++by_rule_[rule];
}

std::map<std::string, uint64_t> Metrics::byRule() const {
    std::lock_guard<std::mutex> g(rule_mu_);
    return by_rule_;
}

} // namespace sdm
