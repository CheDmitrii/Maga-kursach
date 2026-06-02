//
// Простой потокобезопасный логгер с уровнями.
// Сохранена сигнатура singleton'а из исходного проекта — добавлены уровни
// debug/warn и потокобезопасность.
//

#ifndef SDM_LOGGER_H
#define SDM_LOGGER_H

#include <mutex>
#include <ostream>
#include <string>

namespace sdm {

enum class LogLevel { Trace, Debug, Info, Warn, Error };

class logger {
public:
    static logger& getLogger();

    void setLevel(LogLevel lvl);
    void setStream(std::ostream& os);

    void trace(const std::string& msg);
    void debug(const std::string& msg);
    void info (const std::string& msg);
    void warn (const std::string& msg);
    void error(const std::string& msg);

private:
    logger();
    void emit(LogLevel lvl, const char* tag, const std::string& msg);

    std::mutex    mu_;
    LogLevel      level_{LogLevel::Info};
    std::ostream* out_;
};

} // namespace sdm

#endif // SDM_LOGGER_H
