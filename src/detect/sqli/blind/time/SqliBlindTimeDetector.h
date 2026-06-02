//
// Детектор R6_TIME_BASED (Blind SQLi → Time-based).
//
// Идея: атакующий не получает данные прямо, но провоцирует БД ВЫПОЛНИТЬ
// длительную операцию при определённом условии. Бит за битом извлекает
// данные по тому, ответила БД быстро или медленно. Самые частые конструкции:
//
//   PostgreSQL: pg_sleep(N)
//   MySQL:      SLEEP(N), BENCHMARK(N, ...)
//   MSSQL:      WAITFOR DELAY 'hh:mm:ss', WAITFOR TIME ...
//   Oracle:     DBMS_LOCK.SLEEP(N), DBMS_PIPE.RECEIVE_MESSAGE
//
// hyrise/sql-parser даёт вызовы функций как kExprFunctionRef с полем name.
// Сравниваем имя (case-insensitive) со списком "запрещённых ожидальщиков".
//
// WAITFOR — это не функция в MSSQL, а отдельная команда. hyrise её, скорее
// всего, не разберёт (что само по себе попадёт под R1 PARSE_FAIL). На всякий
// случай дублируем поиск подстроки в исходном SQL для WAITFOR — это дешёвая
// страховка от парсеров, которые её всё-таки проглотят.
//

#ifndef SDM_SQLI_BLIND_TIME_DETECTOR_H
#define SDM_SQLI_BLIND_TIME_DETECTOR_H

#include <string>

#include "hsql/sql/SQLStatement.h"

namespace sdm {

class SqliBlindTimeDetector {
public:
    // sql — исходный текст (нужен для подстрочной проверки WAITFOR).
    // stmt — распарсенный statement (для обхода вызовов функций).
    bool hasTimeBasedAttack(const std::string& sql, const hsql::SQLStatement* stmt);

private:
    static bool isSleepFunctionName(const std::string& fn_lower);
    static bool containsWaitfor(const std::string& sql);
};

} // namespace sdm

#endif // SDM_SQLI_BLIND_TIME_DETECTOR_H
