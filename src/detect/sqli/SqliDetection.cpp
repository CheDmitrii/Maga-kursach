//
// Оркестратор детекторов: парсит SQL один раз и прогоняет правила R1..R7.
//

#include "SqliDetection.h"

#include "hsql/SQLParser.h"

namespace sdm {

DetectionResult SqliDetection::analyze(const std::string& sql) {
    hsql::SQLParserResult result;
    hsql::SQLParser::parse(sql, &result);

    // R1: PARSE_FAIL — раньше всех, дальше анализировать нечего.
    {
        std::string reason;
        if (parseFail_.isParseFail(result, reason)) {
            return {Verdict::Block, RuleId::R1_PARSE_FAIL, std::move(reason)};
        }
    }

    // R4: STACKED_QUERIES — проверяем до обхода statements,
    // сам факт >1 statement в одном payload уже криминал.
    if (stacked_.isStacked(result)) {
        return {Verdict::Block, RuleId::R4_STACKED_QUERIES,
                "multiple top-level statements in one payload"};
    }

    // R5: COMMENT_TRUNCATION — лексический скан, не зависит от AST.
    if (comment_.hasSuspiciousComment(sql)) {
        return {Verdict::Block, RuleId::R5_COMMENT_TRUNCATION,
                "comment marker (-- or /*) inside or after closing string literal"};
    }

    // R3, R2, R7, R6 — обход AST.
    for (size_t i = 0; i < result.size(); ++i) {
        const hsql::SQLStatement* stmt = result.getStatement(i);
        if (!stmt) continue;

        if (unionBased_.hasUnion(stmt)) {
            return {Verdict::Block, RuleId::R3_UNION_INJECTION,
                    "UNION / UNION ALL detected in SELECT set-operations"};
        }
        if (boolDet_.hasTautology(stmt)) {
            return {Verdict::Block, RuleId::R2_TAUTOLOGY,
                    "always-true expression detected in WHERE/JOIN/HAVING"};
        }
        if (error_.hasErrorBasedPattern(stmt)) {
            return {Verdict::Block, RuleId::R7_ERROR_BASED,
                    "error-based exfiltration pattern detected "
                    "(CAST/EXTRACTVALUE/UPDATEXML/... with subquery)"};
        }
        if (time_.hasTimeBasedAttack(sql, stmt)) {
            return {Verdict::Block, RuleId::R6_TIME_BASED,
                    "time-based attack pattern detected "
                    "(SLEEP/pg_sleep/BENCHMARK/WAITFOR)"};
        }
    }

    return {Verdict::Allow, "", ""};
}

} // namespace sdm
