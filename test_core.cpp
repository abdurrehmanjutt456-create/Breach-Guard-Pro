// Unit tests (Google Test) for the parts that need no database or internet.
#include <gtest/gtest.h>

#include "detection.hpp"
#include "hibp.hpp"
#include "security.hpp"

using namespace bg;

TEST(Hashing, CorrectPasswordVerifies) {
  std::string h = hashPassword("S3cure!Passw0rd");
  EXPECT_TRUE(verifyPassword("S3cure!Passw0rd", h));
}
TEST(Hashing, WrongPasswordFails) {
  std::string h = hashPassword("S3cure!Passw0rd");
  EXPECT_FALSE(verifyPassword("s3cure!passw0rd", h));
}
TEST(Hashing, SamePasswordGivesDifferentHashes) {
  EXPECT_NE(hashPassword("abc12345"), hashPassword("abc12345"));  // random salt
}
TEST(Hashing, StoredHashDoesNotContainPassword) {
  EXPECT_EQ(hashPassword("MySecret#99").find("MySecret#99"), std::string::npos);
}
TEST(Hashing, BrokenHashFormatIsRejected) {
  EXPECT_FALSE(verifyPassword("x", "not-a-hash"));
}
TEST(Sha1, KnownTestVector) {
  EXPECT_EQ(sha1HexUpper("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
}
TEST(Email, ValidAndInvalid) {
  EXPECT_TRUE(isValidEmail("student@uw.edu.pk"));
  EXPECT_FALSE(isValidEmail("student@"));
  EXPECT_FALSE(isValidEmail("no-at-sign.com"));
  EXPECT_FALSE(isValidEmail("a b@c.com"));
}
TEST(Strength, CommonPasswordIsWeak) {
  auto r = checkPasswordStrength("password123");
  EXPECT_TRUE(r.common);
  EXPECT_EQ(r.level, "weak");
}
TEST(Strength, ShortPasswordIsWeak) { EXPECT_EQ(checkPasswordStrength("Ab1!").level, "weak"); }
TEST(Strength, LongMixedPasswordIsStrong) {
  auto r = checkPasswordStrength("Tr1cky-Horse#Battery9");
  EXPECT_EQ(r.level, "strong");
  EXPECT_TRUE(r.issues.empty());
}
TEST(Strength, MissingSymbolIsReported) {
  auto r = checkPasswordStrength("LongPasswordWith123");
  bool found = false;
  for (auto& s : r.issues) if (s.find("symbols") != std::string::npos) found = true;
  EXPECT_TRUE(found);
}
TEST(PwnedRange, FindsCount) {
  std::string body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n011053FD0102E94D6AE2F8B83D76FAF94F6:1\r\n";
  EXPECT_EQ(parsePwnedRange(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"), 2);
}
TEST(PwnedRange, MissingSuffixIsZero) { EXPECT_EQ(parsePwnedRange("AAAA:5\r\n", "BBBB"), 0); }
TEST(PwnedRange, PaddingEntriesWithZeroAreIgnored) { EXPECT_EQ(parsePwnedRange("ABC:0\r\n", "ABC"), 0); }
TEST(BreachJson, ParsesApiReply) {
  auto b = parseBreachJson(R"([{"Name":"Adobe","Title":"Adobe","BreachDate":"2013-10-04","DataClasses":["Email addresses","Passwords"]}])");
  ASSERT_EQ(b.size(), 1u);
  EXPECT_EQ(b[0].name, "Adobe");
  EXPECT_EQ(b[0].classes.size(), 2u);
  EXPECT_EQ(summarizeBreaches(b), "Adobe (2013)");
}
TEST(BreachJson, BadJsonGivesEmptyList) { EXPECT_TRUE(parseBreachJson("<html>").empty()); }
TEST(Risk, LevelBoundaries) {
  EXPECT_EQ(riskLevel(0), "low");
  EXPECT_EQ(riskLevel(29), "low");
  EXPECT_EQ(riskLevel(30), "medium");
  EXPECT_EQ(riskLevel(59), "medium");
  EXPECT_EQ(riskLevel(60), "high");
  EXPECT_EQ(riskLevel(100), "high");
}
