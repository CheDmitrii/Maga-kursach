//
// Детектор R3_UNION_INJECTION (In-band SQLi → Union-based).
//
// Признак: SELECT содержит set-operation UNION или UNION ALL.
// Проверяется рекурсивно — UNION внутри CTE и подзапросов тоже ловится.
//
// Пример атаки:
//   SELECT name FROM items WHERE id=1
//   UNION SELECT password FROM users--
//

#ifndef SDM_SQLI_UNION_BASED_DETECTOR_H
#define SDM_SQLI_UNION_BASED_DETECTOR_H

#include "hsql/sql/SQLStatement.h"

namespace sdm {

class SqliUnionBasedDetector {
public:
    bool hasUnion(const hsql::SQLStatement* stmt);
};

} // namespace sdm

#endif // SDM_SQLI_UNION_BASED_DETECTOR_H
