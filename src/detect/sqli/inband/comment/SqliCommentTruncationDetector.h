//
// Детектор R5_COMMENT_TRUNCATION.
//
// Идея правила:
//   Легитимный SQL не содержит `--` или `/*` ВНУТРИ строкового литерала,
//   и не открывает комментарий сразу после неожиданно закрытой кавычки.
//   Любой такой случай — характерный признак атаки вида:
//      admin'--   ' OR 1=1 --   ' UNION SELECT ... /*
//
// Алгоритм:
//   Идём посимвольно по исходному тексту SQL (НЕ по AST, так как парсер
//   уже отрезал комментарии). Отслеживаем состояние «внутри строки»:
//     - одинарные кавычки PostgreSQL '...'    с учётом '' как escape
//     - двойные кавычки "..." (идентификаторы)
//     - dollar-quoting $$...$$ или $tag$...$tag$
//   Маркер комментария ВНУТРИ строки или сразу после внезапно закрытой
//   кавычки — повод заблокировать.
//

#ifndef SDM_SQLI_COMMENT_TRUNCATION_DETECTOR_H
#define SDM_SQLI_COMMENT_TRUNCATION_DETECTOR_H

#include <string>

namespace sdm {

class SqliCommentTruncationDetector {
public:
    bool hasSuspiciousComment(const std::string& sql);
};

} // namespace sdm

#endif // SDM_SQLI_COMMENT_TRUNCATION_DETECTOR_H
