#include "logger.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace sdm {

namespace {
const char* level_tag(LogLevel l) {
    switch (l) {
    case LogLevel::Trace: return "TRACE";
    case LogLevel::Debug: return "DEBUG";
    case LogLevel::Info:  return "INFO ";
    case LogLevel::Warn:  return "WARN ";
    case LogLevel::Error: return "ERROR";
    }
    return "?????";
}

std::string now_iso8601() {
    using namespace std::chrono;
    auto    tp  = system_clock::now();
    auto    t   = system_clock::to_time_t(tp);
    auto    ms  = duration_cast<milliseconds>(tp.time_since_epoch()) % 1000;
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%dT%H:%M:%S")
       << '.' << std::setw(3) << std::setfill('0') << ms.count() << 'Z';
    return os.str();
}
} // anonymous namespace

logger::logger() : out_(&std::cout) {
    out_->put('\n');
    *out_ << "[" << now_iso8601() << "] [INFO ] sdm logger initialised\n";
    out_->flush();
}

logger& logger::getLogger() {
    static logger inst;
    return inst;
}

void logger::setLevel(LogLevel lvl) {
    std::lock_guard<std::mutex> g(mu_);
    level_ = lvl;
}

void logger::setStream(std::ostream& os) {
    std::lock_guard<std::mutex> g(mu_);
    out_ = &os;
}

void logger::emit(LogLevel lvl, const char* tag, const std::string& msg) {
    std::lock_guard<std::mutex> g(mu_);
    if (lvl < level_) return;
    *out_ << "[" << now_iso8601() << "] [" << tag << "] " << msg << '\n';
    out_->flush();
}

void logger::trace(const std::string& m) { emit(LogLevel::Trace, level_tag(LogLevel::Trace), m); }
void logger::debug(const std::string& m) { emit(LogLevel::Debug, level_tag(LogLevel::Debug), m); }
void logger::info (const std::string& m) { emit(LogLevel::Info , level_tag(LogLevel::Info ), m); }
void logger::warn (const std::string& m) { emit(LogLevel::Warn , level_tag(LogLevel::Warn ), m); }
void logger::error(const std::string& m) { emit(LogLevel::Error, level_tag(LogLevel::Error), m); }

} // namespace sdm
