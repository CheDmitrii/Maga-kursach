#include "SqliCommentTruncationDetector.h"

#include <cctype>
#include <string_view>

namespace sdm {

bool SqliCommentTruncationDetector::hasSuspiciousComment(const std::string& sql) {
    enum class State { Normal, InSingleQuoted, InDoubleQuoted, InDollarQuoted };
    State st = State::Normal;
    std::string dollar_tag;     // содержимое для $tag$...$tag$

    auto starts_with_at = [&](size_t i, std::string_view needle) {
        if (i + needle.size() > sql.size()) return false;
        for (size_t k = 0; k < needle.size(); ++k) {
            if (sql[i + k] != needle[k]) return false;
        }
        return true;
    };

    for (size_t i = 0; i < sql.size(); ++i) {
        char c = sql[i];

        switch (st) {
        case State::Normal: {
            if (c == '\'') { st = State::InSingleQuoted; break; }
            if (c == '"')  { st = State::InDoubleQuoted; break; }
            // PostgreSQL dollar-quoting:  $$...$$  или  $tag$...$tag$
            if (c == '$') {
                size_t j = i + 1;
                while (j < sql.size() &&
                       (std::isalnum(static_cast<unsigned char>(sql[j])) || sql[j] == '_')) {
                    ++j;
                }
                if (j < sql.size() && sql[j] == '$') {
                    dollar_tag.assign(sql, i, j - i + 1);
                    st = State::InDollarQuoted;
                    i  = j;
                    break;
                }
            }
            break;
        }
        case State::InSingleQuoted: {
            // Маркер комментария ВНУТРИ строки — атака.
            if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') return true;
            if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') return true;
            if (c == '\'') {
                // '' внутри строки — escape, остаёмся внутри.
                if (i + 1 < sql.size() && sql[i + 1] == '\'') { ++i; break; }
                // Строка закрылась. Сразу после неё комментарий — это
                // классический truncation-injection `admin'--`.
                size_t j = i + 1;
                while (j < sql.size() &&
                       std::isspace(static_cast<unsigned char>(sql[j]))) ++j;
                if (j + 1 < sql.size() && sql[j] == '-' && sql[j + 1] == '-') return true;
                if (j + 1 < sql.size() && sql[j] == '/' && sql[j + 1] == '*') return true;
                st = State::Normal;
            }
            break;
        }
        case State::InDoubleQuoted: {
            if (c == '"') {
                if (i + 1 < sql.size() && sql[i + 1] == '"') { ++i; break; }
                st = State::Normal;
            }
            break;
        }
        case State::InDollarQuoted: {
            if (c == '$' && starts_with_at(i, dollar_tag)) {
                i += dollar_tag.size() - 1;
                st = State::Normal;
            }
            break;
        }
        }
    }

    return false;
}

} // namespace sdm
