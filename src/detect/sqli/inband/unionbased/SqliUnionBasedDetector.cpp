#include "SqliUnionBasedDetector.h"
#include "../../ast_walk.h"

#include "hsql/sql/SelectStatement.h"

namespace sdm {

bool SqliUnionBasedDetector::hasUnion(const hsql::SQLStatement* stmt) {
    if (!stmt || stmt->type() != hsql::kStmtSelect) return false;
    const auto* root = static_cast<const hsql::SelectStatement*>(stmt);

    return ast::walkSelects(root, [](const hsql::SelectStatement* s) {
        if (!s->setOperations) return false;
        for (const hsql::SetOperation* op : *s->setOperations) {
            if (op && op->setType == hsql::SetType::kSetUnion) {
                return true;
            }
        }
        return false;
    });
}

} // namespace sdm
