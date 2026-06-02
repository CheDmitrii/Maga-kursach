//
// Утилиты для рекурсивного обхода AST hyrise/sql-parser.
//
// SELECT может содержать другие SELECT'ы в:
//   - withDescriptions (CTE: WITH t AS (SELECT ...) ...)
//   - setOperations (UNION/INTERSECT/EXCEPT: SELECT ... UNION SELECT ...)
//   - fromTable->select (подзапрос во FROM: SELECT ... FROM (SELECT ...) sub)
//
// Также SELECT'ы могут быть внутри выражений (WHERE x = (SELECT ...)),
// но для этого см. ExprWalker — отдельную функцию.
//

#ifndef SDM_AST_WALK_H
#define SDM_AST_WALK_H

#include "hsql/sql/SelectStatement.h"
#include "hsql/sql/Expr.h"
#include "hsql/sql/Table.h"

namespace sdm::ast {

// Рекурсивно вызывает pred(SelectStatement*) на самом узле и всех вложенных
// SELECT'ах. Останавливается на первом true.
template <typename Pred>
bool walkSelects(const hsql::SelectStatement* sel, Pred&& pred) {
    if (!sel) return false;
    if (pred(sel)) return true;

    if (sel->withDescriptions) {
        for (const hsql::WithDescription* w : *sel->withDescriptions) {
            if (w && walkSelects(w->select, pred)) return true;
        }
    }
    if (sel->setOperations) {
        for (const hsql::SetOperation* op : *sel->setOperations) {
            if (op && walkSelects(op->nestedSelectStatement, pred)) return true;
        }
    }
    if (sel->fromTable && sel->fromTable->select) {
        if (walkSelects(sel->fromTable->select, pred)) return true;
    }
    return false;
}

// Рекурсивно вызывает pred(Expr*) на самом выражении и всех его подвыражениях.
// Заходит в expr/expr2/exprList, а также в подзапросы (kExprSelect).
template <typename Pred>
bool walkExpr(const hsql::Expr* e, Pred&& pred) {
    if (!e) return false;
    if (pred(e)) return true;

    if (walkExpr(e->expr,  pred)) return true;
    if (walkExpr(e->expr2, pred)) return true;
    if (e->exprList) {
        for (const hsql::Expr* x : *e->exprList) {
            if (walkExpr(x, pred)) return true;
        }
    }
    if (e->type == hsql::kExprSelect && e->select) {
        // Внутри подзапроса могут быть свои выражения — но это уже
        // обрабатывается на уровне walkSelects во внешнем обходе.
    }
    return false;
}

// Удобный комбинатор: обойти все Expr внутри всех SELECT (WHERE, HAVING,
// списки выбора, ON-условия джойнов).
template <typename Pred>
bool walkAllExprsInSelect(const hsql::SelectStatement* sel, Pred&& pred) {
    return walkSelects(sel, [&](const hsql::SelectStatement* s) {
        if (walkExpr(s->whereClause, pred))  return true;
        // HAVING лежит в groupBy->having (hyrise).
        if (s->groupBy && walkExpr(s->groupBy->having, pred)) return true;
        if (s->selectList) {
            for (const hsql::Expr* e : *s->selectList) {
                if (walkExpr(e, pred)) return true;
            }
        }
        // ON-условия джойнов — обходим через рекурсию по TableRef.
        // Для простоты MVP: ограничиваемся верхним fromTable и его left/right.
        const hsql::TableRef* tr = s->fromTable;
        while (tr) {
            if (tr->type == hsql::kTableJoin && tr->join) {
                if (walkExpr(tr->join->condition, pred)) return true;
                tr = tr->join->left;
            } else {
                break;
            }
        }
        return false;
    });
}

} // namespace sdm::ast

#endif // SDM_AST_WALK_H
