#include "SqliStackedQueriesDetector.h"

namespace sdm {

bool SqliStackedQueriesDetector::isStacked(const hsql::SQLParserResult& res) {
    return res.size() > 1;
}

} // namespace sdm
