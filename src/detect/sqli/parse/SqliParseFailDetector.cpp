#include "SqliParseFailDetector.h"

namespace sdm {

bool SqliParseFailDetector::isParseFail(const hsql::SQLParserResult& res,
                                        std::string& reason) {
    if (res.isValid()) return false;
    const char* msg = res.errorMsg();
    reason = std::string("parser error: ") + (msg ? msg : "unknown");
    return true;
}

} // namespace sdm
