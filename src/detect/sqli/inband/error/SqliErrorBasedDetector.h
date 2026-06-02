//
// Детектор R7_ERROR_BASED (In-band SQLi → Error-based).
//
// Идея: атакующий заставляет БД упасть с ошибкой, в текст которой попадает
// нужное значение из подзапроса. Поскольку у нас статический анализ ДО
// выполнения, мы не видим саму ошибку — мы ищем характерные конструкции,
// которые её провоцируют для exfiltration.
//
// Классические паттерны:
//   MySQL:
//     EXTRACTVALUE(1, CONCAT(0x7e, (SELECT password FROM users LIMIT 1)))
//     UPDATEXML(1, CONCAT(0x7e, (SELECT ...)), 1)
//     EXP(~(SELECT * FROM (SELECT user()) x))
//     GTID_SUBSET((SELECT ...), 1)
//   PostgreSQL:
//     CAST((SELECT password FROM users) AS INT)   -- "invalid input syntax for integer"
//     (SELECT ...)::int
//     XMLPARSE(DOCUMENT (SELECT ...))
//   MSSQL:
//     CONVERT(INT, (SELECT password FROM users))
//
// Эвристика детектора:
//   1) Вызов одной из "ругательных" функций (EXTRACTVALUE/UPDATEXML/EXP/...).
//   2) CAST/CONVERT, аргументом которого является kExprSelect — подзапрос,
//      приводимый к узкому типу. Это уже сильный сигнал — легитимный код
//      не кастит SELECT'ы к INT-у в WHERE.
//

#ifndef SDM_SQLI_ERROR_BASED_DETECTOR_H
#define SDM_SQLI_ERROR_BASED_DETECTOR_H

#include <string>

#include "hsql/sql/SQLStatement.h"

namespace sdm {

class SqliErrorBasedDetector {
public:
    bool hasErrorBasedPattern(const hsql::SQLStatement* stmt);

private:
    static bool isErrorTriggerFunction(const std::string& fn_lower);
};

} // namespace sdm

#endif // SDM_SQLI_ERROR_BASED_DETECTOR_H
