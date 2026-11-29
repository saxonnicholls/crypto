//
//  terminal.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The terminal: prompts that do not echo, colour only when a person is looking, and a process that leaves no core
// file. When input is not a terminal (a script, a test) each prompt reads one line of standard input instead.

#ifndef snicholls_crypto_apps_wallet_terminal_hpp
#define snicholls_crypto_apps_wallet_terminal_hpp

#include <array>
#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>

#include <sys/resource.h>
#include <termios.h>
#include <unistd.h>

namespace snicholls::wallet {

inline bool input_is_terminal() noexcept { return ::isatty(STDIN_FILENO) == 1; }
inline bool output_is_terminal() noexcept { return ::isatty(STDOUT_FILENO) == 1; }

// No core dump holds a key
inline void harden_process() noexcept
{
    const struct rlimit none{0, 0};
    (void)::setrlimit(RLIMIT_CORE, &none);
}

// A line of typed secret text in a fixed buffer, wiped when it goes
class secret_line {
public:
    secret_line() = default;
    secret_line(const secret_line&) = delete;
    secret_line& operator=(const secret_line&) = delete;
    ~secret_line() { clear(); }

    void clear() noexcept
    {
        volatile char* p = data_.data();
        for (std::size_t i = 0; i < data_.size(); ++i)
            p[i] = 0;
        size_ = 0;
    }
    bool push_back(char c) noexcept
    {
        if (size_ == data_.size())
            return false;
        data_[size_++] = c;
        return true;
    }
    void pop_back() noexcept
    {
        if (size_ > 0)
            data_[--size_] = 0;
    }
    [[nodiscard]] std::string_view view() const noexcept { return {data_.data(), size_}; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }

private:
    std::array<char, 512> data_{};
    std::size_t size_ = 0;
};

// One line without its newline; false at end of input or when the line is too long
inline bool read_secret(std::string_view prompt, secret_line& out)
{
    out.clear();
    const bool tty = input_is_terminal();
    struct termios saved {};
    if (tty) {
        std::fprintf(stderr, "%.*s", static_cast<int>(prompt.size()), prompt.data());
        std::fflush(stderr);
        if (::tcgetattr(STDIN_FILENO, &saved) != 0)
            return false;
        struct termios quiet = saved;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    bool ok = false, too_long = false;
    for (;;) {
        char c = 0;
        const ssize_t n = ::read(STDIN_FILENO, &c, 1);   // unbuffered: no secret is left in a stdio buffer
        if (n != 1)
            break;
        if (c == '\n') {
            ok = true;
            break;
        }
        if (c == '\r')
            continue;
        if (!out.push_back(c))
            too_long = true;
    }
    if (tty) {
        (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        std::fputc('\n', stderr);
    }
    if (too_long)
        out.clear();
    return ok && !too_long;
}

inline bool read_line(std::string_view prompt, std::string& out)
{
    out.clear();
    if (input_is_terminal()) {
        std::fprintf(stderr, "%.*s", static_cast<int>(prompt.size()), prompt.data());
        std::fflush(stderr);
    }
    for (;;) {
        char c = 0;
        if (::read(STDIN_FILENO, &c, 1) != 1)
            return !out.empty();
        if (c == '\n')
            return true;
        if (c != '\r')
            out.push_back(c);
    }
}

// ANSI colours, empty when output is a file or a pipe
struct palette {
    bool on = output_is_terminal();
    [[nodiscard]] const char* word(std::size_t i) const noexcept
    {
        static constexpr const char* six[] = {"\033[1;36m", "\033[1;33m", "\033[1;32m", "\033[1;35m", "\033[1;34m", "\033[1;37m"};
        return on ? six[i % 6] : "";
    }
    [[nodiscard]] const char* dim() const noexcept { return on ? "\033[2m" : ""; }
    [[nodiscard]] const char* bold() const noexcept { return on ? "\033[1m" : ""; }
    [[nodiscard]] const char* warn() const noexcept { return on ? "\033[1;31m" : ""; }
    [[nodiscard]] const char* good() const noexcept { return on ? "\033[32m" : ""; }
    [[nodiscard]] const char* off() const noexcept { return on ? "\033[0m" : ""; }
};

}

#endif
