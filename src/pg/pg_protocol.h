//
// PostgreSQL wire-protocol v3 — парсер заголовков и извлечение SQL.
//
// Все сообщения протокола v3 (кроме StartupMessage/SSLRequest):
//   byte1   тип сообщения ('Q', 'P', 'X', 'B', 'E', 'S', ...)
//   int32   длина (включает сами 4 байта длины, НЕ включает type-байт)
//   bytes   payload длиной (length - 4)
//
// Нас интересуют сообщения с SQL-текстом:
//   'Q'  Simple Query           payload = null-terminated SQL
//   'P'  Parse (prepared)       payload = stmt_name\0 SQL\0 int16 nparams int32[nparams]
//
// StartupMessage не имеет байта-типа — у него только int32 length + int32 protocol_version.
// На MVP его не анализируем (передаём наверх) — он проходит до открытия сессии.
//

#ifndef SDM_PG_PROTOCOL_H
#define SDM_PG_PROTOCOL_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sdm {

struct PgMessage {
    char                 type;     // 'Q', 'P', 'X', ...
    uint32_t             length;   // длина из заголовка (вкл. поле длины, без type-байта)
    std::vector<uint8_t> payload;  // тело сообщения, payload.size() == length - 4
};

class PgProtocolParser {
public:
    // Пытается распарсить ОДНО сообщение из начала буфера.
    // Возвращает nullopt, если данных пока недостаточно.
    // bytes_consumed заполняется реально потреблённым количеством байт
    // (1 байт type + length).
    std::optional<PgMessage> tryParse(const uint8_t* data, size_t size,
                                      size_t& bytes_consumed);

    // Достаёт текст SQL из сообщения 'Q' или 'P'.
    // Возвращает nullopt для других типов.
    static std::optional<std::string> extractSql(const PgMessage& msg);

    // Формирует ErrorResponse ('E') с заданным SQLSTATE и текстом.
    // Используется при BLOCK-вердикте для ответа клиенту.
    static std::vector<uint8_t> buildErrorResponse(const std::string& sqlstate,
                                                   const std::string& message);
};

} // namespace sdm

#endif // SDM_PG_PROTOCOL_H
