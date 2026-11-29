//
//  json.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// A small strict JSON reader for the replies of RPC nodes, and the quoting of strings sent to them. Numbers are kept
// as their text: balances are larger than any built-in integer. A stand-in: the family's JSON is core-adapters',
// which this library does not pin.

#ifndef snicholls_crypto_apps_wallet_json_hpp
#define snicholls_crypto_apps_wallet_json_hpp

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace snicholls::wallet {

struct json {
    enum class kind { null, boolean, number, string, array, object };
    kind type = kind::null;
    bool truth = false;
    std::string text;   // a string's value, or a number exactly as written
    std::vector<json> items;          // an array's values
    std::vector<std::string> names;   // an object's member names, in order
    std::vector<json> values;         // and their values, beside them

    [[nodiscard]] const json* get(std::string_view key) const noexcept
    {
        for (std::size_t i = 0; i < names.size(); ++i)
            if (names[i] == key)
                return &values[i];
        return nullptr;
    }
    [[nodiscard]] bool has_members() const noexcept { return !names.empty(); }
    [[nodiscard]] const json* at(std::size_t i) const noexcept { return i < items.size() ? &items[i] : nullptr; }
    [[nodiscard]] bool is_string() const noexcept { return type == kind::string; }
    [[nodiscard]] bool is_number() const noexcept { return type == kind::number; }
};

namespace detail {

class json_reader {
public:
    explicit json_reader(std::string_view s) : s_(s) {}

    std::optional<json> document()
    {
        auto v = value(0);
        space();
        if (!v || i_ != s_.size())
            return std::nullopt;
        return v;
    }

private:
    void space()
    {
        while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\n' || s_[i_] == '\r' || s_[i_] == '\t'))
            ++i_;
    }
    bool take(char c)
    {
        if (i_ < s_.size() && s_[i_] == c) {
            ++i_;
            return true;
        }
        return false;
    }
    bool word(std::string_view w)
    {
        if (s_.substr(i_, w.size()) != w)
            return false;
        i_ += w.size();
        return true;
    }
    static void utf8(std::string& out, unsigned cp)
    {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        } else {
            out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
        }
    }
    std::optional<unsigned> hex4()
    {
        if (i_ + 4 > s_.size())
            return std::nullopt;
        unsigned v = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = s_[i_++];
            const int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (d < 0)
                return std::nullopt;
            v = v * 16 + static_cast<unsigned>(d);
        }
        return v;
    }
    std::optional<std::string> string()
    {
        if (!take('"'))
            return std::nullopt;
        std::string out;
        while (i_ < s_.size()) {
            const char c = s_[i_++];
            if (c == '"')
                return out;
            if (static_cast<unsigned char>(c) < 0x20)
                return std::nullopt;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (i_ >= s_.size())
                return std::nullopt;
            const char e = s_[i_++];
            switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                auto cp = hex4();
                if (!cp)
                    return std::nullopt;
                if (*cp >= 0xd800 && *cp < 0xdc00) {
                    if (!word("\\u"))
                        return std::nullopt;
                    const auto low = hex4();
                    if (!low || *low < 0xdc00 || *low > 0xdfff)
                        return std::nullopt;
                    cp = 0x10000 + ((*cp - 0xd800) << 10) + (*low - 0xdc00);
                } else if (*cp >= 0xdc00 && *cp <= 0xdfff) {
                    return std::nullopt;
                }
                utf8(out, *cp);
                break;
            }
            default: return std::nullopt;
            }
        }
        return std::nullopt;
    }
    std::optional<json> number()
    {
        const std::size_t start = i_;
        (void)take('-');
        const std::size_t digits = i_;
        while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9')
            ++i_;
        if (i_ == digits || (s_[digits] == '0' && i_ - digits > 1))
            return std::nullopt;
        if (take('.')) {
            const std::size_t f = i_;
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9')
                ++i_;
            if (i_ == f)
                return std::nullopt;
        }
        if (i_ < s_.size() && (s_[i_] == 'e' || s_[i_] == 'E')) {
            ++i_;
            if (i_ < s_.size() && (s_[i_] == '+' || s_[i_] == '-'))
                ++i_;
            const std::size_t e = i_;
            while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9')
                ++i_;
            if (i_ == e)
                return std::nullopt;
        }
        json v;
        v.type = json::kind::number;
        v.text = std::string(s_.substr(start, i_ - start));
        return v;
    }
    std::optional<json> value(int depth)
    {
        if (depth > 64)
            return std::nullopt;
        space();
        if (i_ >= s_.size())
            return std::nullopt;
        json v;
        const char c = s_[i_];
        if (c == '{') {
            ++i_;
            v.type = json::kind::object;
            space();
            if (take('}'))
                return v;
            for (;;) {
                space();
                auto key = string();
                space();
                if (!key || !take(':'))
                    return std::nullopt;
                auto member = value(depth + 1);
                if (!member)
                    return std::nullopt;
                v.names.push_back(std::move(*key));
                v.values.push_back(std::move(*member));
                space();
                if (take('}'))
                    return v;
                if (!take(','))
                    return std::nullopt;
            }
        }
        if (c == '[') {
            ++i_;
            v.type = json::kind::array;
            space();
            if (take(']'))
                return v;
            for (;;) {
                auto item = value(depth + 1);
                if (!item)
                    return std::nullopt;
                v.items.push_back(std::move(*item));
                space();
                if (take(']'))
                    return v;
                if (!take(','))
                    return std::nullopt;
            }
        }
        if (c == '"') {
            auto s = string();
            if (!s)
                return std::nullopt;
            v.type = json::kind::string;
            v.text = std::move(*s);
            return v;
        }
        if (word("true")) {
            v.type = json::kind::boolean;
            v.truth = true;
            return v;
        }
        if (word("false")) {
            v.type = json::kind::boolean;
            return v;
        }
        if (word("null"))
            return v;
        return number();
    }

    std::string_view s_;
    std::size_t i_ = 0;
};

}

inline std::optional<json> json_parse(std::string_view text) { return detail::json_reader(text).document(); }

// A string as a JSON string, quotes included
inline std::string json_quote(std::string_view s)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = "\"";
    for (const char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (u < 0x20) {
            out += "\\u00";
            out.push_back(hex[u >> 4]);
            out.push_back(hex[u & 0xf]);
        } else {
            out.push_back(c);
        }
    }
    out.push_back('"');
    return out;
}

}

#endif
