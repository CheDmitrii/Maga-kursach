//
// Реализация парсера PG wire-protocol v3.
//

#include "pg_protocol.h"

#include <arpa/inet.h>
#include <cstring>

namespace sdm {

namespace {

// Читает int32 в network byte order из произвольного места буфера.
uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) |
           (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) <<  8) |
           (uint32_t(p[3]));
}

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xff;
    p[1] = (v >> 16) & 0xff;
    p[2] = (v >>  8) & 0xff;
    p[3] =  v        & 0xff;
}

} // anonymous namespace

std::optional<PgMessage> PgProtocolParser::tryParse(const uint8_t* data, size_t size,
                                                   size_t& bytes_consumed) {
    bytes_consumed = 0;
    if (!data) return std::nullopt;

    // Минимум: 1 байт type + 4 байта length.
    if (size < 5) return std::nullopt;

    char     type   = static_cast<char>(data[0]);
    uint32_t length = read_be32(&data[1]);

    // Длина включает сами 4 байта поля длины, значит payload = length - 4.
    // Минимально допустимая длина — 4 (пустой payload).
    if (length < 4)  return std::nullopt;
    if (length > 1024u * 1024u * 64u) {
        // Защита от заведомо некорректных значений (>64 МБ — точно атака/glitch).
        return std::nullopt;
    }

    size_t total = 1 + size_t(length); // 1 байт type + length-байт (включая 4 байта поля длины)
    if (size < total) return std::nullopt;

    PgMessage msg;
    msg.type   = type;
    msg.length = length;

    size_t payload_size = length - 4;
    msg.payload.assign(data + 5, data + 5 + payload_size);

    bytes_consumed = total;
    return msg;
}

std::optional<std::string> PgProtocolParser::extractSql(const PgMessage& msg) {
    if (msg.type == 'Q') {
        // Simple Query: вся payload — null-terminated SQL.
        if (msg.payload.empty()) return std::string{};
        // Уберём терминальный \0, если он есть.
        size_t n = msg.payload.size();
        if (msg.payload.back() == 0) --n;
        return std::string(reinterpret_cast<const char*>(msg.payload.data()), n);
    }

    if (msg.type == 'P') {
        // Parse: [stmt_name \0] [SQL \0] [int16 nparams] [int32 param_oids...]
        // Извлекаем второй null-terminated блок.
        const uint8_t* p   = msg.payload.data();
        const uint8_t* end = p + msg.payload.size();

        // skip stmt_name
        while (p < end && *p != 0) ++p;
        if (p >= end) return std::nullopt;
        ++p; // skip \0

        const uint8_t* sql_begin = p;
        while (p < end && *p != 0) ++p;
        if (p > end) return std::nullopt;

        return std::string(reinterpret_cast<const char*>(sql_begin),
                           reinterpret_cast<const char*>(p));
    }

    return std::nullopt;
}

std::vector<uint8_t> PgProtocolParser::buildErrorResponse(const std::string& sqlstate,
                                                          const std::string& message) {
    // ErrorResponse 'E':
    //   byte1  'E'
    //   int32  length
    //   { byte1 field_type; string field_value\0 }*  затем нулевой байт-терминатор
    //
    // Минимально нужные поля:
    //   'S' Severity        ("ERROR")
    //   'V' Severity v8.0+  ("ERROR")  — опционально, для совместимости
    //   'C' Code (SQLSTATE) (sqlstate)
    //   'M' Message         (message)
    //   \0  terminator

    auto append_field = [](std::vector<uint8_t>& out, char tag, const std::string& v) {
        out.push_back(static_cast<uint8_t>(tag));
        out.insert(out.end(), v.begin(), v.end());
        out.push_back(0);
    };

    std::vector<uint8_t> body;
    append_field(body, 'S', "ERROR");
    append_field(body, 'V', "ERROR");
    append_field(body, 'C', sqlstate);
    append_field(body, 'M', message);
    body.push_back(0); // final terminator

    uint32_t length = uint32_t(4 + body.size()); // length включает само поле length

    std::vector<uint8_t> out;
    out.reserve(1 + length);
    out.push_back('E');
    uint8_t lb[4];
    write_be32(lb, length);
    out.insert(out.end(), lb, lb + 4);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

} // namespace sdm
