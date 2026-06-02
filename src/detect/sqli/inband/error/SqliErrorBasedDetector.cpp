#include "SqliErrorBasedDetector.h"
#include "../../ast_walk.h"

#include <algorithm>
#include <cctype>

#include "hsql/sql/SelectStatement.h"
#include "hsql/sql/Expr.h"

namespace sdm {

namespace {

std::string to_lower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return r;
}

// Содержит ли поддерево подзапрос SELECT (kExprSelect)?
bool subtree_has_subquery(const hsql::Expr* e) {
    bool found = false;
    ast::walkExpr(e, [&](const hsql::Expr* x) {
        if (x->type == hsql::kExprSelect) { found = true; return true; }
        return false;
    });
    return found;
}

} // anonymous namespace

bool SqliErrorBasedDetector::isErrorTriggerFunction(const std::string& fn_lower) {
    // Список функций, чаще всего использующихся для error-based exfiltration.
    static const char* kNames[] = {
        // MySQL
        "extractvalue",
        "updatexml",
        "exp",
        "gtid_subset",
        "polygon",
        "linestring",
        "multipoint",
        // PostgreSQL
        "xmlparse",
        "xmltype",
        // MSSQL/общие
        "convert",
        "cast",
    };
    for (const char* n : kNames) {
        if (fn_lower == n) return true;
    }
    return false;
}

bool SqliErrorBasedDetector::hasErrorBasedPattern(const hsql::SQLStatement* stmt) {
    if (!stmt || stmt->type() != hsql::kStmtSelect) return false;
    const auto* root = static_cast<const hsql::SelectStatement*>(stmt);

    return ast::walkAllExprsInSelect(root, [](const hsql::Expr* e) {
        // 1) CAST(... AS T) с подзапросом внутри — error-based exfiltration.
        // В hyrise CAST — это отдельный тип выражения kExprCast.
        if (e->type == hsql::kExprCast) {
            if (subtree_has_subquery(e->expr)) return true;
        }

        // 2) Вызовы "ругательных" функций.
        if (e->type == hsql::kExprFunctionRef && e->name) {
            std::string fn = to_lower(e->name);
            if (isErrorTriggerFunction(fn)) {
                // EXTRACTVALUE/UPDATEXML/CONVERT/CAST/EXP — сами по себе
                // ещё не атака, нужно содержание подзапроса внутри аргументов.
                if (e->exprList) {
                    for (const hsql::Expr* arg : *e->exprList) {
                        if (subtree_has_subquery(arg)) return true;
                    }
                }
                // Однако EXTRACTVALUE/UPDATEXML/GTID_SUBSET в принципе
                // в нашем приложении (users/items) не используются —
                // их одного появления уже достаточно.
                if (fn == "extractvalue" || fn == "updatexml" ||
                    fn == "gtid_subset" || fn == "xmltype" || fn == "xmlparse") {
                    return true;
                }
            }
        }
        return false;
    });
}

} // namespace sdm
