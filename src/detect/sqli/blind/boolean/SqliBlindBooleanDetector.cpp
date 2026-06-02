//
// Реализация R2_TAUTOLOGY.
//
// История правок относительно оригинала:
//   - убран дубликат tryEvalConstantNumeric (был и приватный кривой,
//     и свободная функция одновременно)
//   - починена UB-переменная `result` в evaluateOperatorValue
//   - kOpCast корректно сравнивается с expr->opType только если
//     expr->type == kExprOperator; ранее сравнивалось с opType без проверки type
//   - добавлен <algorithm> для std::transform
//   - добавлена поддержка JOIN ON и HAVING
//   - добавлена поддержка литералов TRUE/FALSE (приходят как kExprLiteralInt
//     1/0 в hyrise, защищаемся и от kExprLiteralString вариантов)
//

#include "SqliBlindBooleanDetector.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <string>
#include <vector>

#include "hsql/sql/Table.h"
#include "../../ast_walk.h"

namespace sdm {namespace {
        ExprEvalResult compare_doubles(double l, double r, hsql::OperatorType op) {
            bool ok = false;
            switch (op) {
            case hsql::kOpEquals: ok = (l == r);
                break;
            case hsql::kOpNotEquals: ok = (l != r);
                break;
            case hsql::kOpLess: ok = (l < r);
                break;
            case hsql::kOpGreater: ok = (l > r);
                break;
            case hsql::kOpLessEq: ok = (l <= r);
                break;
            case hsql::kOpGreaterEq: ok = (l >= r);
                break;
            default: return ExprEvalResult::Unknown;
            }
            return ok ? ExprEvalResult::AlwaysTrue : ExprEvalResult::AlwaysFalse;
        }

        ExprEvalResult compare_strings(const std::string& l, const std::string& r, hsql::OperatorType op) {
            bool ok = false;
            switch (op) {
            case hsql::kOpEquals: ok = (l == r);
                break;
            case hsql::kOpNotEquals: ok = (l != r);
                break;
            case hsql::kOpLess: ok = (l < r);
                break;
            case hsql::kOpGreater: ok = (l > r);
                break;
            case hsql::kOpLessEq: ok = (l <= r);
                break;
            case hsql::kOpGreaterEq: ok = (l >= r);
                break;
            default: return ExprEvalResult::Unknown;
            }
            return ok ? ExprEvalResult::AlwaysTrue : ExprEvalResult::AlwaysFalse;
        }

        bool is_string_literal_truthy(const hsql::Expr* e) {
            // Иногда парсер может прокинуть TRUE/FALSE как идентификатор/строку.
            if (!e) return false;
            if (e->type != hsql::kExprLiteralString || !e->name) return false;
            std::string s(e->name);
            std::transform(s.begin(), s.end(), s.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            return s == "true";
        }

        bool is_string_literal_falsy(const hsql::Expr* e) {
            if (!e) return false;
            if (e->type != hsql::kExprLiteralString || !e->name) return false;
            std::string s(e->name);
            std::transform(s.begin(), s.end(), s.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            return s == "false";
        }
    } // anonymous namespace


    bool SqliBlindBooleanDetector::hasTautology(const hsql::SQLStatement* stmt) {
        if (!stmt || stmt->type() != hsql::kStmtSelect) return false;
        const auto* root = static_cast<const hsql::SelectStatement*>(stmt);

        return ast::walkSelects(root, [this](const hsql::SelectStatement* s) {
            return isAlwaysTrueWhere(s);
        });
    }

    bool SqliBlindBooleanDetector::isAlwaysTrueWhere(const hsql::SelectStatement* stmt) {
        if (!stmt) return false;

        if (stmt->whereClause && evaluateExpr(stmt->whereClause) == ExprEvalResult::AlwaysTrue) {
            return true;
        }
        // HAVING в hyrise лежит в groupBy->having, а не отдельным полем.
        if (stmt->groupBy && stmt->groupBy->having &&
            evaluateExpr(stmt->groupBy->having) == ExprEvalResult::AlwaysTrue) {
            return true;
        }
        if (stmt->fromTable && joinHasAlwaysTrue(stmt->fromTable)) {
            return true;
        }
        return false;
    }

    bool SqliBlindBooleanDetector::joinHasAlwaysTrue(const hsql::TableRef* tref) {
        if (!tref) return false;

        if (tref->type == hsql::kTableJoin && tref->join) {
            // ON-условие join'а.
            if (tref->join->condition &&
                evaluateExpr(tref->join->condition) == ExprEvalResult::AlwaysTrue) {
                return true;
            }
            if (joinHasAlwaysTrue(tref->join->left)) return true;
            if (joinHasAlwaysTrue(tref->join->right)) return true;
        }

        // CROSS JOIN / неявный список таблиц.
        if (tref->type == hsql::kTableCrossProduct && tref->list) {
            for (const hsql::TableRef* t : *tref->list) {
                if (joinHasAlwaysTrue(t)) return true;
            }
        }
        return false;
    }

    ExprEvalResult SqliBlindBooleanDetector::evaluateExpr(const hsql::Expr* exp) {
        if (!exp) return ExprEvalResult::Unknown;

        switch (exp->type) {
        case hsql::kExprOperator:
            return evaluateOperator(exp);

        case hsql::kExprLiteralInt:
            // WHERE 1   — всегда true,  WHERE 0 — всегда false.
            return exp->ival != 0 ? ExprEvalResult::AlwaysTrue : ExprEvalResult::AlwaysFalse;

        case hsql::kExprLiteralFloat:
            return exp->fval != 0.0 ? ExprEvalResult::AlwaysTrue : ExprEvalResult::AlwaysFalse;

        case hsql::kExprLiteralString:
            // Некоторые парсеры отдают TRUE/FALSE как строковый литерал.
            if (is_string_literal_truthy(exp)) return ExprEvalResult::AlwaysTrue;
            if (is_string_literal_falsy(exp)) return ExprEvalResult::AlwaysFalse;
            return ExprEvalResult::Unknown;

        case hsql::kExprLiteralNull:
            // NULL в булевом контексте — это UNKNOWN, что для нас не AlwaysTrue.
            return ExprEvalResult::Unknown;

        default:
            return ExprEvalResult::Unknown;
        }
    }

    ExprEvalResult SqliBlindBooleanDetector::evaluateOperator(const hsql::Expr* expr) {
        if (!expr) return ExprEvalResult::Unknown;

        // Логические связки.
        if (expr->opType == hsql::kOpOr) {
            auto l = evaluateExpr(expr->expr);
            auto r = evaluateExpr(expr->expr2);
            if (l == ExprEvalResult::AlwaysTrue || r == ExprEvalResult::AlwaysTrue)
                return ExprEvalResult::AlwaysTrue;
            if (l == ExprEvalResult::AlwaysFalse && r == ExprEvalResult::AlwaysFalse)
                return ExprEvalResult::AlwaysFalse;
            return ExprEvalResult::Unknown;
        }

        if (expr->opType == hsql::kOpAnd) {
            auto l = evaluateExpr(expr->expr);
            auto r = evaluateExpr(expr->expr2);
            if (l == ExprEvalResult::AlwaysTrue && r == ExprEvalResult::AlwaysTrue)
                return ExprEvalResult::AlwaysTrue;
            if (l == ExprEvalResult::AlwaysFalse || r == ExprEvalResult::AlwaysFalse)
                return ExprEvalResult::AlwaysFalse;
            return ExprEvalResult::Unknown;
        }

        if (expr->opType == hsql::kOpNot) {
            auto v = evaluateExpr(expr->expr);
            if (v == ExprEvalResult::AlwaysFalse) return ExprEvalResult::AlwaysTrue;
            if (v == ExprEvalResult::AlwaysTrue) return ExprEvalResult::AlwaysFalse;
            return ExprEvalResult::Unknown;
        }

        // IS NULL / IS NOT NULL.
        if (expr->opType == hsql::kOpIsNull) {
            return evaluateIsNull(expr);
        }

        // Сравнения = != < > <= >=
        switch (expr->opType) {
        case hsql::kOpEquals:
        case hsql::kOpNotEquals:
        case hsql::kOpLess:
        case hsql::kOpGreater:
        case hsql::kOpLessEq:
        case hsql::kOpGreaterEq:
            return evaluateComparison(expr);
        default:
            break;
        }

        return ExprEvalResult::Unknown;
    }

    ExprEvalResult SqliBlindBooleanDetector::evaluateIsNull(const hsql::Expr* expr) {
        // hsql::kOpIsNull у Expr означает оператор IS NULL.
        // Различение IS NULL vs IS NOT NULL в hyrise делается флагом
        // expr->opType == kOpIsNull + наличие notNull-обёртки kOpNot.
        // Для MVP — если операнд явно NULL-литерал, IS NULL -> true.
        if (!expr->expr) return ExprEvalResult::Unknown;
        if (expr->expr->type == hsql::kExprLiteralNull)
            return ExprEvalResult::AlwaysTrue;
        return ExprEvalResult::Unknown;
    }

    ExprEvalResult SqliBlindBooleanDetector::evaluateComparison(const hsql::Expr* expr) {
        // Сначала пробуем как числа.
        auto ln = tryEvalConstantNumeric(expr->expr);
        auto rn = tryEvalConstantNumeric(expr->expr2);
        if (ln.has_value() && rn.has_value()) {
            return compare_doubles(*ln, *rn, expr->opType);
        }

        // Затем как строки.
        auto ls = tryEvalConstantString(expr->expr);
        auto rs = tryEvalConstantString(expr->expr2);
        if (ls.has_value() && rs.has_value()) {
            return compare_strings(*ls, *rs, expr->opType);
        }

        return ExprEvalResult::Unknown;
    }

    std::optional<double> SqliBlindBooleanDetector::tryEvalConstantNumeric(const hsql::Expr* expr) {
        if (!expr) return std::nullopt;

        if (expr->type == hsql::kExprLiteralInt)
            return static_cast<double>(expr->ival);
        if (expr->type == hsql::kExprLiteralFloat)
            return expr->fval;

        if (expr->type == hsql::kExprLiteralString) {
            if (!expr->name) return std::nullopt;
            std::string s(expr->name);
            std::transform(s.begin(), s.end(), s.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            if (s == "true") return 1.0;
            if (s == "false") return 0.0;
            try { return std::stod(s); }
            catch (...) { return std::nullopt; }
        }

        if (expr->type == hsql::kExprLiteralNull) return std::nullopt;

        if (expr->type != hsql::kExprOperator) return std::nullopt;

        // CAST(... AS INT) — в hyrise это отдельный тип выражения kExprCast,
        // а не оператор. Прокидываемся к дочернему выражению.
        if (expr->type == hsql::kExprCast)
            return tryEvalConstantNumeric(expr->expr);

        if (expr->type != hsql::kExprOperator) return std::nullopt;

        // Унарный минус.
        if (expr->opType == hsql::kOpUnaryMinus) {
            auto v = tryEvalConstantNumeric(expr->expr);
            if (v) return -*v;
            return std::nullopt;
        }

        auto left = tryEvalConstantNumeric(expr->expr);
        auto right = tryEvalConstantNumeric(expr->expr2);
        if (!left || !right) return std::nullopt;

        double l = *left, r = *right;
        switch (expr->opType) {
        case hsql::kOpPlus: return l + r;
        case hsql::kOpMinus: return l - r;
        case hsql::kOpAsterisk: return l * r;
        case hsql::kOpSlash: return r == 0.0 ? std::nullopt : std::optional<double>(l / r);
        case hsql::kOpPercentage: return r == 0.0 ? std::nullopt : std::optional<double>(std::fmod(l, r));
        case hsql::kOpCaret: return std::pow(l, r);
        default: return std::nullopt;
        }
    }

    std::optional<std::string> SqliBlindBooleanDetector::tryEvalConstantString(const hsql::Expr* expr) {
        if (!expr) return std::nullopt;

        if (expr->type == hsql::kExprLiteralString) {
            if (!expr->name) return std::nullopt;
            return std::string(expr->name);
        }
        // CAST ('a' AS TEXT) — отдельный тип выражения в hyrise.
        if (expr->type == hsql::kExprCast) {
            return tryEvalConstantString(expr->expr);
        }
        return std::nullopt;
    }
} // namespace sdm
