//
// Простейший YAML-парсер под фиксированную схему sdm.yaml.
// Поддерживает только то, что нужно конфигу: пары ключ:значение,
// двухуровневое вложение через отступы (2 пробела), значения в кавычках
// и без. Никаких списков, якорей, multi-line strings.
// Этого достаточно: формат конфига зафиксирован разделом 9.1 ТЗ.
//

#include "config.h"

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace sdm {

namespace {

std::string trim(std::string s) {
    auto issp = [](unsigned char c) { return std::isspace(c); };
    while (!s.empty() && issp(s.front())) s.erase(s.begin());
    while (!s.empty() && issp(s.back()))  s.pop_back();
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = s.substr(1, s.size() - 2);
    } else if (s.size() >= 2 && s.front() == '\'' && s.back() == '\'') {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

size_t indent_of(const std::string& line) {
    size_t i = 0;
    while (i < line.size() && line[i] == ' ') ++i;
    return i;
}

// Разбирает строку host:port из значения "0.0.0.0:5432".
void parse_host_port(const std::string& v, std::string& host, uint16_t& port) {
    auto pos = v.rfind(':');
    if (pos == std::string::npos) {
        host = v;
        return;
    }
    host = v.substr(0, pos);
    try {
        int p = std::stoi(v.substr(pos + 1));
        if (p > 0 && p < 65536) port = static_cast<uint16_t>(p);
    } catch (...) { /* оставляем дефолт */ }
}

} // anonymous namespace

Config loadConfig(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) {
        throw std::runtime_error("cannot open config: " + path);
    }

    Config cfg;
    std::string line;
    std::string section;            // текущий top-level ключ (listen/upstream/...)

    while (std::getline(f, line)) {
        // strip comments
        auto hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);
        if (trim(line).empty()) continue;

        size_t indent = indent_of(line);
        std::string content = line.substr(indent);
        auto colon = content.find(':');
        if (colon == std::string::npos) continue;
        std::string key = trim(content.substr(0, colon));
        std::string val = trim(content.substr(colon + 1));

        if (indent == 0) {
            // top-level
            section = key;
            if (val.empty()) continue; // вложенная секция
            // одиночный ключ верхнего уровня (mode, admin_token)
            if (key == "mode") {
                cfg.mode = (val == "passive") ? Mode::Passive : Mode::Enforce;
            } else if (key == "admin_token") {
                cfg.admin_token = val;
            }
        } else {
            // nested
            if (section == "listen") {
                if (key == "proxy") parse_host_port(val, cfg.proxy_listen_host, cfg.proxy_listen_port);
                else if (key == "admin") parse_host_port(val, cfg.admin_listen_host, cfg.admin_listen_port);
            } else if (section == "upstream") {
                if (key == "host") cfg.upstream_host = val;
                else if (key == "port") {
                    try { cfg.upstream_port = static_cast<uint16_t>(std::stoi(val)); }
                    catch (...) {}
                }
            } else if (section == "logging") {
                if (key == "level") cfg.log_level = val;
                else if (key == "file") cfg.log_file = val;
            } else if (section == "incidents_db") {
                if (key == "conninfo") cfg.incidents_conninfo = val;
            }
        }
    }

    return cfg;
}

} // namespace sdm
