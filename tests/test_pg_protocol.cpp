//
// Unit-тесты парсера PostgreSQL wire-protocol.
//

#include <gtest/gtest.h>

#include <cstring>

#include "../src/pg/pg_protocol.h"

using sdm::PgProtocolParser;
using sdm::PgMessage;

namespace {

// Помощник: собирает сырое сообщение [type][be32 length][payload].
std::vector<uint8_t> makeMsg(char type, const std::string& payload) {
    std::vector<uint8_t> out;
    out.push_back(static_cast<uint8_t>(type));
    uint32_t len = uint32_t(4 + payload.size());
    out.push_back((len >> 24) & 0xff);
    out.push_back((len >> 16) & 0xff);
    out.push_back((len >>  8) & 0xff);
    out.push_back( len        & 0xff);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

} // anonymous namespace

TEST(PgProtocol, ParseSimpleQuery) {
    auto raw = makeMsg('Q', std::string("SELECT 1") + '\0');
    PgProtocolParser p;
    size_t consumed = 0;
    auto m = p.tryParse(raw.data(), raw.size(), consumed);
    ASSERT_TRUE(m.has_value());
    EXPECT_EQ(m->type, 'Q');
    EXPECT_EQ(consumed, raw.size());

    auto sql = PgProtocolParser::extractSql(*m);
    ASSERT_TRUE(sql.has_value());
    EXPECT_EQ(*sql, "SELECT 1");
}

TEST(PgProtocol, ParseInsufficientReturnsNullopt) {
    std::vector<uint8_t> raw = {'Q', 0, 0, 0, 50, 'h', 'i'};
    PgProtocolParser p;
    size_t consumed = 0;
    auto m = p.tryParse(raw.data(), raw.size(), consumed);
    EXPECT_FALSE(m.has_value());
    EXPECT_EQ(consumed, 0u);
}

TEST(PgProtocol, ParseParseMessage) {
    // P: stmt_name\0 SQL\0 int16 nparams int32[nparams]
    std::string payload;
    payload += '\0';                       // stmt_name = ""
    payload += "SELECT $1";
    payload += '\0';
    payload += '\0'; payload += '\0';      // int16 nparams = 0
    auto raw = makeMsg('P', payload);

    PgProtocolParser p;
    size_t consumed = 0;
    auto m = p.tryParse(raw.data(), raw.size(), consumed);
    ASSERT_TRUE(m.has_value());
    EXPECT_EQ(m->type, 'P');

    auto sql = PgProtocolParser::extractSql(*m);
    ASSERT_TRUE(sql.has_value());
    EXPECT_EQ(*sql, "SELECT $1");
}

TEST(PgProtocol, ExtractSqlForUnknownTypeIsEmpty) {
    auto raw = makeMsg('X', std::string{});
    PgProtocolParser p;
    size_t consumed = 0;
    auto m = p.tryParse(raw.data(), raw.size(), consumed);
    ASSERT_TRUE(m.has_value());
    auto sql = PgProtocolParser::extractSql(*m);
    EXPECT_FALSE(sql.has_value());
}

TEST(PgProtocol, BuildErrorResponseFormat) {
    auto bytes = PgProtocolParser::buildErrorResponse("28000", "blocked");
    ASSERT_GE(bytes.size(), 5u);
    EXPECT_EQ(bytes[0], 'E');
    uint32_t len = (uint32_t(bytes[1]) << 24) | (uint32_t(bytes[2]) << 16) |
                   (uint32_t(bytes[3]) <<  8) |  uint32_t(bytes[4]);
    EXPECT_EQ(len, bytes.size() - 1); // length включает себя, не type
    // Сообщение должно содержать SQLSTATE и текст.
    std::string body(bytes.begin() + 5, bytes.end());
    EXPECT_NE(body.find("28000"), std::string::npos);
    EXPECT_NE(body.find("blocked"), std::string::npos);
}

TEST(PgProtocol, TwoMessagesBackToBack) {
    auto a = makeMsg('Q', std::string("SELECT 1") + '\0');
    auto b = makeMsg('Q', std::string("SELECT 2") + '\0');
    std::vector<uint8_t> combined;
    combined.insert(combined.end(), a.begin(), a.end());
    combined.insert(combined.end(), b.begin(), b.end());

    PgProtocolParser p;
    size_t consumed = 0;
    auto m1 = p.tryParse(combined.data(), combined.size(), consumed);
    ASSERT_TRUE(m1.has_value());
    EXPECT_EQ(consumed, a.size());

    auto m2 = p.tryParse(combined.data() + consumed,
                         combined.size() - consumed, consumed);
    ASSERT_TRUE(m2.has_value());
    EXPECT_EQ(consumed, b.size());
}
