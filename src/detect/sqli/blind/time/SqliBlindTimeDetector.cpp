#include "SqliBlindTimeDetector.h"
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

// Регистронезависимый поиск whole-word подстроки в SQL.
// Используется для WAITFOR — слово в SQL, окружённое неальфанумериками.
bool find_word_ci(const std::string& haystack, const std::string& needle_lower) {
    if (needle_lower.empty()) return false;
    auto is_word = [](unsigned char c) {
        return std::isalnum(c) || c == '_';
    };
    size_t n = needle_lower.size();
    for (size_t i = 0; i + n <= haystack.size(); ++i) {
        bool ok = true;
        for (size_t k = 0; k < n; ++k) {
            if (std::tolower(static_cast<unsigned char>(haystack[i + k])) != needle_lower[k]) {
                ok = false; break;
            }
        }
        if (!ok) continue;
        if (i > 0 && is_word(haystack[i - 1])) continue;
        if (i + n < haystack.size() && is_word(haystack[i + n])) continue;
        return true;
    }
    return false;
}

} // anonymous namespace

bool SqliBlindTimeDetector::isSleepFunctionName(const std::string& fn_lower) {
    // Список функций, провоцирующих задержку, по разным диалектам.
    static const char* kNames[] = {
        "sleep",                    // MySQL
        "pg_sleep",                 // PostgreSQL
        "pg_sleep_for",
        "pg_sleep_until",
        "benchmark",                // MySQL
        "dbms_lock.sleep",          // Oracle
        "dbms_pipe.receive_message" // Oracle
    };
    for (const char* n : kNames) {
        if (fn_lower == n) return true;
    }
    return false;
}

bool SqliBlindTimeDetector::containsWaitfor(const std::string& sql) {
    // WAITFOR DELAY '0:0:10'  /  WAITFOR TIME '...'
    return find_word_ci(sql, "waitfor");
}

bool SqliBlindTimeDetector::hasTimeBasedAttack(const std::string& sql,
                                               const hsql::SQLStatement* stmt) {
    if (containsWaitfor(sql)) return true;

    if (!stmt || stmt->type() != hsql::kStmtSelect) return false;
    const auto* root = static_cast<const hsql::SelectStatement*>(stmt);

    return ast::walkAllExprsInSelect(root, [](const hsql::Expr* e) {
        if (e->type != hsql::kExprFunctionRef) return false;
        if (!e->name) return false;
        return isSleepFunctionName(to_lower(e->name));
    });
}

} // namespace sdm
