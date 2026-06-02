//
// Минимальный YAML-loader для конфигурации SDM.
// Используется без внешних зависимостей — формат фиксирован разделом 9.1 ТЗ.
//

#ifndef SDM_CONFIG_H
#define SDM_CONFIG_H

#include <atomic>
#include <string>

namespace sdm {

enum class Mode { Enforce, Passive };

struct Config {
    // listen.proxy
    std::string proxy_listen_host{"0.0.0.0"};
    uint16_t    proxy_listen_port{5432};
    // listen.admin
    std::string admin_listen_host{"127.0.0.1"};
    uint16_t    admin_listen_port{8080};
    // upstream
    std::string upstream_host{"127.0.0.1"};
    uint16_t    upstream_port{5433};
    // mode
    std::atomic<Mode> mode{Mode::Enforce};
    // logging
    std::string log_level{"info"};
    std::string log_file{"/var/log/sdm/sdm.log"};
    // incidents
    std::string incidents_conninfo{"host=127.0.0.1 port=5433 user=sdm dbname=app"};
    // admin
    std::string admin_token{"REPLACE_ME"};

    // Конструктор копирования (atomic нельзя копировать напрямую).
    Config() = default;
    Config(const Config& o)
        : proxy_listen_host(o.proxy_listen_host),
          proxy_listen_port(o.proxy_listen_port),
          admin_listen_host(o.admin_listen_host),
          admin_listen_port(o.admin_listen_port),
          upstream_host(o.upstream_host),
          upstream_port(o.upstream_port),
          mode(o.mode.load()),
          log_level(o.log_level),
          log_file(o.log_file),
          incidents_conninfo(o.incidents_conninfo),
          admin_token(o.admin_token) {}

    Config& operator=(const Config& o) {
        if (this == &o) return *this;
        proxy_listen_host  = o.proxy_listen_host;
        proxy_listen_port  = o.proxy_listen_port;
        admin_listen_host  = o.admin_listen_host;
        admin_listen_port  = o.admin_listen_port;
        upstream_host      = o.upstream_host;
        upstream_port      = o.upstream_port;
        mode.store(o.mode.load());
        log_level          = o.log_level;
        log_file           = o.log_file;
        incidents_conninfo = o.incidents_conninfo;
        admin_token        = o.admin_token;
        return *this;
    }
};

// Загружает конфиг из YAML-файла.
// Бросает std::runtime_error при ошибке IO/формата.
Config loadConfig(const std::string& path);

} // namespace sdm

#endif // SDM_CONFIG_H
