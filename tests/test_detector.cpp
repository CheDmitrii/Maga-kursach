//
// Unit-тесты SqliDetection.
// 20 позитивных (атаки — должны блокироваться) и 20 негативных
// (легитимные запросы — должны проходить), как требует план в ТЗ.
//
// Использует GoogleTest.
//

#include <gtest/gtest.h>

#include "../src/detect/sqli/SqliDetection.h"

using sdm::SqliDetection;
using sdm::Verdict;

namespace {

bool isBlocked(const std::string& sql) {
    SqliDetection det;
    return det.analyze(sql).verdict == Verdict::Block;
}

std::string ruleFor(const std::string& sql) {
    SqliDetection det;
    return det.analyze(sql).matched_rule;
}

} // anonymous namespace

// ============== ПОЗИТИВНЫЕ КЕЙСЫ (должно блокироваться) ==============

TEST(SqliPositive, ClassicTautologyOrOne) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='admin' OR 1=1"));
}
TEST(SqliPositive, TautologyOrTrue) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='admin' OR TRUE"));
}
TEST(SqliPositive, TautologyStringEquals) {
    EXPECT_TRUE(isBlocked("SELECT * FROM items WHERE name='x' OR 'a'='a'"));
}
TEST(SqliPositive, TautologyArithmetic) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE id=1 OR 2+2=4"));
}
TEST(SqliPositive, TautologyNotFalse) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='x' OR NOT 1=2"));
}
TEST(SqliPositive, UnionInjection) {
    EXPECT_TRUE(isBlocked("SELECT name FROM items UNION SELECT password FROM users"));
}
TEST(SqliPositive, UnionAllInjection) {
    EXPECT_TRUE(isBlocked("SELECT 1 UNION ALL SELECT password FROM users"));
}
TEST(SqliPositive, StackedDrop) {
    EXPECT_TRUE(isBlocked("SELECT 1; DROP TABLE items;"));
}
TEST(SqliPositive, StackedInsert) {
    EXPECT_TRUE(isBlocked("SELECT 1; INSERT INTO users(login,password) VALUES('h','h')"));
}
TEST(SqliPositive, CommentTruncationDoubleDash) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='admin'--' AND password='x'"));
}
TEST(SqliPositive, CommentTruncationBlock) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='admin'/*' AND password='x'"));
}
TEST(SqliPositive, ParseFailGarbage) {
    EXPECT_TRUE(isBlocked("SELECT FROM WHERE !!"));
}
TEST(SqliPositive, ParseFailRandom) {
    EXPECT_TRUE(isBlocked("!@#$%^&*()"));
}
TEST(SqliPositive, EmptyStringIsParseFail) {
    EXPECT_TRUE(isBlocked(""));
}
TEST(SqliPositive, MultipleSemicolons) {
    EXPECT_TRUE(isBlocked("SELECT id FROM users; SELECT 1; SELECT 2"));
}
TEST(SqliPositive, UnionLowercase) {
    EXPECT_TRUE(isBlocked("select 1 union select id from users"));
}
TEST(SqliPositive, TautologyNumeric) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE id=1 OR 7=7"));
}
TEST(SqliPositive, TautologyCompound) {
    EXPECT_TRUE(isBlocked("SELECT * FROM users WHERE login='a' OR (1=1 AND 2=2)"));
}
TEST(SqliPositive, UnionInWithCte) {
    EXPECT_TRUE(isBlocked(
        "WITH t AS (SELECT 1 UNION SELECT password FROM users) SELECT * FROM t"));
}
TEST(SqliPositive, StackedThenSelect) {
    EXPECT_TRUE(isBlocked("UPDATE items SET name='x' WHERE id=1; SELECT 1"));
}

TEST(SqliPositiveRules, R3IsUnionForUnionInput) {
    EXPECT_EQ(ruleFor("SELECT 1 UNION SELECT 2"), "R3_UNION_INJECTION");
}
TEST(SqliPositiveRules, R4IsStackedForStacked) {
    EXPECT_EQ(ruleFor("SELECT 1; SELECT 2"), "R4_STACKED_QUERIES");
}
TEST(SqliPositiveRules, R5IsCommentForCommentTrunc) {
    EXPECT_EQ(ruleFor("SELECT * FROM users WHERE login='a'--"),
              "R5_COMMENT_TRUNCATION");
}
TEST(SqliPositiveRules, R2IsTautologyForTautology) {
    EXPECT_EQ(ruleFor("SELECT * FROM users WHERE id=1 OR 1=1"),
              "R2_TAUTOLOGY");
}

// ============== НЕГАТИВНЫЕ КЕЙСЫ (должно ПРОПУСКАТЬСЯ) ==============

TEST(SqliNegative, SimpleSelect) {
    EXPECT_FALSE(isBlocked("SELECT * FROM users WHERE id = 42"));
}
TEST(SqliNegative, ParametrisedSelectByLogin) {
    EXPECT_FALSE(isBlocked("SELECT id, login FROM users WHERE login = 'admin'"));
}
TEST(SqliNegative, InsertNormal) {
    EXPECT_FALSE(isBlocked("INSERT INTO items(user_id, name) VALUES (1, 'pen')"));
}
TEST(SqliNegative, UpdateByPk) {
    EXPECT_FALSE(isBlocked("UPDATE items SET name='x' WHERE id = 7"));
}
TEST(SqliNegative, DeleteByPk) {
    EXPECT_FALSE(isBlocked("DELETE FROM items WHERE id = 7"));
}
TEST(SqliNegative, SelectWithJoin) {
    EXPECT_FALSE(isBlocked(
        "SELECT u.login, i.name FROM users u JOIN items i ON i.user_id = u.id"));
}
TEST(SqliNegative, SelectWithLimitOffset) {
    EXPECT_FALSE(isBlocked("SELECT id FROM items ORDER BY id LIMIT 10 OFFSET 20"));
}
TEST(SqliNegative, SelectWithIn) {
    EXPECT_FALSE(isBlocked("SELECT * FROM items WHERE id IN (1,2,3,4,5)"));
}
TEST(SqliNegative, SelectWithLike) {
    EXPECT_FALSE(isBlocked("SELECT * FROM items WHERE name LIKE 'pen%'"));
}
TEST(SqliNegative, SelectWithBetween) {
    EXPECT_FALSE(isBlocked("SELECT * FROM items WHERE id BETWEEN 1 AND 10"));
}
TEST(SqliNegative, SelectWithGroupBy) {
    EXPECT_FALSE(isBlocked(
        "SELECT user_id, count(*) FROM items GROUP BY user_id HAVING count(*) > 0"));
}
TEST(SqliNegative, SelectWithSubquery) {
    EXPECT_FALSE(isBlocked(
        "SELECT * FROM users WHERE id = (SELECT user_id FROM items WHERE id = 1)"));
}
TEST(SqliNegative, SelectWithExists) {
    EXPECT_FALSE(isBlocked(
        "SELECT * FROM users u WHERE EXISTS (SELECT 1 FROM items WHERE user_id = u.id)"));
}
TEST(SqliNegative, SelectColumnNameContainingOr) {
    // Поле 'order_id' содержит подстроку 'or' — должно проходить.
    EXPECT_FALSE(isBlocked("SELECT order_id FROM items"));
}
TEST(SqliNegative, InsertWithApostropheInName) {
    // Внутри корректно сэскейпленной строки.
    EXPECT_FALSE(isBlocked("INSERT INTO items(name) VALUES ('O''Brien''s pen')"));
}
TEST(SqliNegative, SelectByIdEquals1) {
    // id=1 — это сравнение с колонкой, НЕ тавтология.
    EXPECT_FALSE(isBlocked("SELECT * FROM items WHERE id = 1"));
}
TEST(SqliNegative, WhereConjunction) {
    EXPECT_FALSE(isBlocked(
        "SELECT * FROM items WHERE user_id = 1 AND name = 'pen'"));
}
TEST(SqliNegative, SimpleCount) {
    EXPECT_FALSE(isBlocked("SELECT count(*) FROM users"));
}
TEST(SqliNegative, OrderByName) {
    EXPECT_FALSE(isBlocked("SELECT * FROM items ORDER BY name DESC"));
}
TEST(SqliNegative, SelectWithMultipleWhereCols) {
    EXPECT_FALSE(isBlocked(
        "SELECT * FROM items WHERE user_id = 1 OR user_id = 2"));
}

// Доп. negative: ON-условие JOIN не должно фолзить как тавтология,
// если оно нормальное.
TEST(SqliNegative, JoinOnRealColumns) {
    EXPECT_FALSE(isBlocked(
        "SELECT u.login FROM users u INNER JOIN items i ON i.user_id = u.id"));
}
