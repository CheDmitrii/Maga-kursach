//
// Boolean-детектор всегда-истинных выражений в WHERE/JOIN/HAVING.
// Реализует правило R2_TAUTOLOGY.
//
// Поддерживаются:
//   - арифметика (+ - * / % ^), унарный минус
//   - сравнения =, !=, <, >, <=, >=
//   - логические AND, OR, NOT
//   - IS NULL / IS NOT NULL для литеральных NULL
//   - CAST константных выражений
//   - сравнение строковых литералов на = и !=
//   - литералы TRUE/FALSE (через kExprLiteralString name=="true"/"false"
//     или kExprLiteralInt 1/0 в зависимости от того, как парсер их даёт)
//

#ifndef SDM_SQLI_BLIND_BOOLEAN_DETECTOR_H
#define SDM_SQLI_BLIND_BOOLEAN_DETECTOR_H

#include <optional>
#include <string>

#include "hsql/sql/Expr.h"
#include "hsql/sql/SelectStatement.h"

namespace sdm {

enum class ExprEvalResult {
    AlwaysTrue,
    AlwaysFalse,
    Unknown
};

class SqliBlindBooleanDetector {
public:
    // Главная точка входа для R2_TAUTOLOGY.
    // Сам рекурсивно обходит CTE/подзапросы/set-operations.
    bool hasTautology(const hsql::SQLStatement* stmt);

    // Проверяет ОДИН SELECT (WHERE / HAVING / JOIN ON верхнего уровня).
    // Используется и снаружи, и внутренним обходом hasTautology.
    bool isAlwaysTrueWhere(const hsql::SelectStatement* stmt);

    // Прямая проверка произвольного выражения (используется тестами).
    ExprEvalResult evaluateExpr(const hsql::Expr* exp);

private:
    ExprEvalResult evaluateOperator(const hsql::Expr* expr);
    ExprEvalResult evaluateComparison(const hsql::Expr* expr);
    ExprEvalResult evaluateIsNull(const hsql::Expr* expr);

    std::optional<double>      tryEvalConstantNumeric(const hsql::Expr* expr);
    std::optional<std::string> tryEvalConstantString (const hsql::Expr* expr);

    // Проверка узлов TableRef на наличие тавтологий в ON-условиях JOIN.
    bool joinHasAlwaysTrue(const hsql::TableRef* tref);
};

} // namespace sdm

#endif // SDM_SQLI_BLIND_BOOLEAN_DETECTOR_H
