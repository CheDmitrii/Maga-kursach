//
// SDM — модуль распознавания SQL-инъекций.
// Оркестратор детекторов.
//
// Каждое правило реализовано в собственном классе-детекторе. SqliDetection
// прогоняет их по фиксированному порядку и возвращает первый сработавший
// вердикт.
//
// R1 PARSE_FAIL          → SqliParseFailDetector
// R2 TAUTOLOGY           → SqliBlindBooleanDetector       (Blind / Boolean)
// R3 UNION_INJECTION     → SqliUnionBasedDetector         (In-band / Union)
// R4 STACKED_QUERIES     → SqliStackedQueriesDetector
// R5 COMMENT_TRUNCATION  → SqliCommentTruncationDetector  (In-band / lexical)
// R6 TIME_BASED          → SqliBlindTimeDetector          (Blind / Time)
// R7 ERROR_BASED         → SqliErrorBasedDetector         (In-band / Error)
//

#ifndef SDM_SQLI_DETECTION_H
#define SDM_SQLI_DETECTION_H

#include <string>

#include "parse/SqliParseFailDetector.h"
#include "stacked/SqliStackedQueriesDetector.h"
#include "blind/boolean/SqliBlindBooleanDetector.h"
#include "blind/time/SqliBlindTimeDetector.h"
#include "inband/unionbased/SqliUnionBasedDetector.h"
#include "inband/comment/SqliCommentTruncationDetector.h"
#include "inband/error/SqliErrorBasedDetector.h"

namespace sdm {

enum class Verdict {
    Allow,
    Block
};

// Имена правил используются и в логах, и в счётчиках admin/api/stats.
struct RuleId {
    static constexpr const char* R1_PARSE_FAIL         = "R1_PARSE_FAIL";
    static constexpr const char* R2_TAUTOLOGY          = "R2_TAUTOLOGY";
    static constexpr const char* R3_UNION_INJECTION    = "R3_UNION_INJECTION";
    static constexpr const char* R4_STACKED_QUERIES    = "R4_STACKED_QUERIES";
    static constexpr const char* R5_COMMENT_TRUNCATION = "R5_COMMENT_TRUNCATION";
    static constexpr const char* R6_TIME_BASED         = "R6_TIME_BASED";
    static constexpr const char* R7_ERROR_BASED        = "R7_ERROR_BASED";
};

struct DetectionResult {
    Verdict     verdict{Verdict::Allow};
    std::string matched_rule;   // пусто, если verdict == Allow
    std::string reason;         // человекочитаемая причина для лога/инцидента
};

class SqliDetection {
public:
    // Главная точка входа. Запускает правила в строгом порядке R1..R7
    // и возвращает первый сработавший вердикт.
    DetectionResult analyze(const std::string& sql);

private:
    SqliParseFailDetector          parseFail_;
    SqliStackedQueriesDetector     stacked_;
    SqliCommentTruncationDetector  comment_;
    SqliUnionBasedDetector         unionBased_;
    SqliBlindBooleanDetector       boolDet_;
    SqliBlindTimeDetector          time_;
    SqliErrorBasedDetector         error_;
};

} // namespace sdm

#endif // SDM_SQLI_DETECTION_H
