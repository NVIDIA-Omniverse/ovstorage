// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "json_subset.hpp"

#include <charconv>
#include <cstddef>
#include <set>
#include <utility>

namespace ovstorage::usd_resolver::capi
{

const JsonValue* JsonValue::find(std::string_view key) const
{
    if (const auto* members = std::get_if<Object>(&value))
    {
        for (const auto& member : *members)
        {
            if (member.key == key)
                return &member.value;
        }
    }
    return nullptr;
}

const std::string* JsonValue::asString() const
{
    return std::get_if<std::string>(&value);
}

const std::uint64_t* JsonValue::asInteger() const
{
    return std::get_if<std::uint64_t>(&value);
}

namespace
{

constexpr std::size_t kMaxBytes = 1024 * 1024;
constexpr unsigned kMaxDepth = 32;

struct ParseError
{
    std::size_t offset;
    const char* message;
};

void appendUtf8(std::string& out, std::uint32_t scalar)
{
    if (scalar < 0x80)
    {
        out.push_back(static_cast<char>(scalar));
        return;
    }

    unsigned shift;
    if (scalar < 0x800)
    {
        shift = 6;
        out.push_back(static_cast<char>(0xc0 | (scalar >> shift)));
    }
    else if (scalar < 0x10000)
    {
        shift = 12;
        out.push_back(static_cast<char>(0xe0 | (scalar >> shift)));
    }
    else
    {
        shift = 18;
        out.push_back(static_cast<char>(0xf0 | (scalar >> shift)));
    }
    while (shift > 0)
    {
        shift -= 6;
        out.push_back(static_cast<char>(0x80 | ((scalar >> shift) & 0x3f)));
    }
}

class Reader
{
public:
    explicit Reader(std::string_view text) : text_(text) {}

    JsonValue document()
    {
        if (text_.size() > kMaxBytes)
            throw ParseError{kMaxBytes, "input exceeds 1 MiB"};
        JsonValue root = value(0);
        whitespace();
        if (pos_ != text_.size())
            throw ParseError{pos_, "trailing data"};
        return root;
    }

private:
    char peek() const { return pos_ < text_.size() ? text_[pos_] : '\0'; }

    void whitespace()
    {
        while (peek() == ' ' || peek() == '\t' || peek() == '\r' || peek() == '\n')
            ++pos_;
    }

    bool consume(char c)
    {
        if (peek() != c)
            return false;
        ++pos_;
        return true;
    }

    void expect(char c, const char* message)
    {
        if (!consume(c))
            throw ParseError{pos_, message};
    }

    JsonValue value(unsigned depth)
    {
        whitespace();
        const char c = peek();
        if ((c == '[' || c == '{') && depth == kMaxDepth)
            throw ParseError{pos_, "nesting exceeds 32"};
        switch (c)
        {
        case '{': return JsonValue{object(depth + 1)};
        case '[': return JsonValue{array(depth + 1)};
        case '"': return JsonValue{string()};
        case 't': literal("true"); return JsonValue{true};
        case 'f': literal("false"); return JsonValue{false};
        case 'n': literal("null"); return JsonValue{};
        default:
            if (c >= '0' && c <= '9')
                return JsonValue{integer()};
            throw ParseError{pos_, "expected JSON value"};
        }
    }

    JsonValue::Object object(unsigned depth)
    {
        ++pos_; // opening brace
        JsonValue::Object result;
        std::set<std::string> keys;
        whitespace();
        if (consume('}'))
            return result;
        do
        {
            whitespace();
            const auto start = pos_;
            auto key = string();
            if (!keys.insert(key).second)
                throw ParseError{start, "duplicate object key"};
            whitespace();
            expect(':', "expected ':'");
            result.push_back({std::move(key), value(depth)});
            whitespace();
        } while (consume(','));
        expect('}', "expected ',' or '}'");
        return result;
    }

    JsonValue::Array array(unsigned depth)
    {
        ++pos_; // opening bracket
        JsonValue::Array result;
        whitespace();
        if (consume(']'))
            return result;
        do
        {
            result.push_back(value(depth));
            whitespace();
        } while (consume(','));
        expect(']', "expected ',' or ']'");
        return result;
    }

    void literal(std::string_view word)
    {
        for (char c : word)
            expect(c, "invalid literal");
    }

    std::uint64_t integer()
    {
        const auto start = pos_;
        if (consume('0') && peek() >= '0' && peek() <= '9')
            throw ParseError{pos_, "leading zero in integer"};
        while (peek() >= '0' && peek() <= '9')
            ++pos_;
        if (peek() == '.' || peek() == 'e' || peek() == 'E')
            throw ParseError{pos_, "expected integer"};
        std::uint64_t result;
        if (std::from_chars(text_.data() + start, text_.data() + pos_, result).ec != std::errc{})
            throw ParseError{start, "integer out of range"};
        return result;
    }

    std::uint32_t hexQuad()
    {
        std::uint32_t code = 0;
        for (int i = 0; i < 4; ++i)
        {
            const char c = peek();
            unsigned digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else throw ParseError{pos_, "expected hexadecimal digit"};
            code = code * 16 + digit;
            ++pos_;
        }
        return code;
    }

    void escape(std::string& out)
    {
        const auto start = pos_;
        if (pos_ == text_.size())
            throw ParseError{pos_, "incomplete escape"};
        switch (text_[pos_++])
        {
        case '"':  out.push_back('"'); return;
        case '\\': out.push_back('\\'); return;
        case '/':  out.push_back('/'); return;
        case 'b':  out.push_back('\b'); return;
        case 'f':  out.push_back('\f'); return;
        case 'n':  out.push_back('\n'); return;
        case 'r':  out.push_back('\r'); return;
        case 't':  out.push_back('\t'); return;
        case 'u': break;
        default: throw ParseError{start, "unknown escape"};
        }
        auto scalar = hexQuad();
        if (scalar >= 0xd800 && scalar <= 0xdbff)
        {
            expect('\\', "expected low surrogate escape");
            expect('u', "expected low surrogate escape");
            const auto lowStart = pos_;
            const auto low = hexQuad();
            if (low < 0xdc00 || low > 0xdfff)
                throw ParseError{lowStart, "expected low surrogate"};
            scalar = 0x10000 + ((scalar - 0xd800) << 10) + (low - 0xdc00);
        }
        else if (scalar >= 0xdc00 && scalar <= 0xdfff)
            throw ParseError{start, "unpaired low surrogate"};
        appendUtf8(out, scalar);
    }

    void copyUtf8(std::string& out)
    {
        const auto start = pos_;
        const auto lead = static_cast<unsigned char>(text_[pos_++]);
        if (lead < 0xc2 || lead > 0xf4)
            throw ParseError{start, "invalid UTF-8 leading byte"};
        const unsigned length = lead < 0xe0 ? 2 : (lead < 0xf0 ? 3 : 4);
        for (unsigned i = 1; i < length; ++i)
        {
            const auto byte = static_cast<unsigned char>(peek());
            if (byte < 0x80 || byte > 0xbf)
                throw ParseError{pos_, "expected UTF-8 continuation byte"};
            // The second byte rules out overlong forms, surrogates and values above U+10FFFF.
            if (i == 1 && ((lead == 0xe0 && byte < 0xa0) || (lead == 0xed && byte >= 0xa0) ||
                           (lead == 0xf0 && byte < 0x90) || (lead == 0xf4 && byte >= 0x90)))
                throw ParseError{pos_, "invalid UTF-8 scalar"};
            ++pos_;
        }
        out.append(text_.substr(start, length));
    }

    std::string string()
    {
        expect('"', "expected string");
        std::string result;
        while (!consume('"'))
        {
            if (pos_ == text_.size())
                throw ParseError{pos_, "unterminated string"};
            const auto byte = static_cast<unsigned char>(peek());
            if (byte < 0x20)
                throw ParseError{pos_, "unescaped control character"};
            if (consume('\\'))
                escape(result);
            else if (byte >= 0x80)
                copyUtf8(result);
            else
                result.push_back(text_[pos_++]);
        }
        return result;
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

} // namespace

bool parseJson(std::string_view text, JsonValue& out, std::string& error)
{
    try
    {
        out = Reader(text).document();
        error.clear();
        return true;
    }
    catch (const ParseError& failure)
    {
        error = "byte " + std::to_string(failure.offset) + ": " + failure.message;
        return false;
    }
}

} // namespace ovstorage::usd_resolver::capi
