//
// Детектор R1_PARSE_FAIL.
//
// Любой синтаксически невалидный payload считается атакой:
// легитимный клиент приложения формирует валидный SQL.
//

#ifndef SDM_SQLI_PARSE_FAIL_DETECTOR_H
#define SDM_SQLI_PARSE_FAIL_DETECTOR_H

#include <string>

#include "hsql/SQLParser.h"

namespace sdm {

class SqliParseFailDetector {
public:
    // Возвращает true, если парсер не смог разобрать запрос.
    // reason заполняется текстом ошибки парсера для лога инцидента.
    bool isParseFail(const hsql::SQLParserResult& res, std::string& reason);
};

} // namespace sdm

#endif // SDM_SQLI_PARSE_FAIL_DETECTOR_H
