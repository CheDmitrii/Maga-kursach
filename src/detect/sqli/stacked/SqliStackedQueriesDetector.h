//
// Детектор R4_STACKED_QUERIES.
//
// Признак: парсер вернул >1 top-level statement в одном payload.
// Легитимный клиент приложения всегда шлёт один statement за раз.
//
// Пример атаки:
//   SELECT * FROM users WHERE id=1; DROP TABLE items;
//

#ifndef SDM_SQLI_STACKED_QUERIES_DETECTOR_H
#define SDM_SQLI_STACKED_QUERIES_DETECTOR_H

#include "hsql/SQLParser.h"

namespace sdm {

class SqliStackedQueriesDetector {
public:
    bool isStacked(const hsql::SQLParserResult& res);
};

} // namespace sdm

#endif // SDM_SQLI_STACKED_QUERIES_DETECTOR_H
