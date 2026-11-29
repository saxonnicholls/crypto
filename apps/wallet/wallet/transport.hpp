//
//  transport.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// One HTTPS request, made by the system's `curl`, started without a shell. The URL (which holds the API key of a paid
// RPC endpoint), the headers and the body go to curl on its standard input as a configuration, never on its command
// line, where other programs could read them. Only https is allowed, and http to this machine.
//
// A stand-in behind one function: ts-moveables' HTTP client (and its WebSocket, for watching) replaces it.

#ifndef snicholls_crypto_apps_wallet_transport_hpp
#define snicholls_crypto_apps_wallet_transport_hpp

#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace snicholls::wallet {

struct http_reply {
    bool ok = false;      // a reply arrived (whatever its status)
    long status = 0;
    std::string body;
    std::string error;    // why not, never containing the URL
};

// "https://host/path?key" -> "host": what may be shown of an endpoint
inline std::string host_of(std::string_view url)
{
    const auto scheme = url.find("://");
    if (scheme == std::string_view::npos)
        return "?";
    url.remove_prefix(scheme + 3);
    if (const auto at = url.find('@'); at != std::string_view::npos && at < url.find('/'))
        url.remove_prefix(at + 1);
    return std::string(url.substr(0, url.find_first_of("/?#")));
}

inline bool url_allowed(std::string_view url)
{
    for (const char c : url)
        if (static_cast<unsigned char>(c) <= 0x20 || c == '"' || c == '\\' || static_cast<unsigned char>(c) >= 0x7f)
            return false;
    if (url.substr(0, 8) == "https://")
        return url.size() > 8;
    for (const std::string_view local : {"http://127.0.0.1", "http://localhost", "http://[::1]"})
        if (url.substr(0, local.size()) == local)
            return true;
    return false;
}

namespace detail {

// A value inside the double quotes of a curl configuration line
inline std::string curl_quoted(std::string_view s)
{
    std::string out;
    for (const char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out.push_back(c);
        }
    }
    return out;
}

}

// POSTs `body` (JSON), or GETs when `body` is empty
inline http_reply http_request(const std::string& url, const std::string& body, const std::vector<std::string>& headers = {})
{
    http_reply reply;
    if (!url_allowed(url)) {
        reply.error = "the endpoint must be an https:// URL (http:// only to this machine)";
        return reply;
    }
    std::string config = "silent\nshow-error\nmax-time = 30\nconnect-timeout = 10\nproto = \"=https,http\"\nmax-redirs = 0\n";
    config += "url = \"" + detail::curl_quoted(url) + "\"\n";
    config += "write-out = \"\\n%{http_code}\"\n";
    for (const auto& h : headers)
        config += "header = \"" + detail::curl_quoted(h) + "\"\n";
    if (!body.empty()) {
        config += "header = \"Content-Type: application/json\"\n";
        config += "data-binary = \"" + detail::curl_quoted(body) + "\"\n";
    }
    int to_child[2], from_child[2];
    if (::pipe(to_child) != 0)
        return reply;
    if (::pipe(from_child) != 0) {
        ::close(to_child[0]);
        ::close(to_child[1]);
        return reply;
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        reply.error = "could not start curl";
        return reply;
    }
    if (pid == 0) {
        ::dup2(to_child[0], STDIN_FILENO);
        ::dup2(from_child[1], STDOUT_FILENO);
        ::close(to_child[0]);
        ::close(to_child[1]);
        ::close(from_child[0]);
        ::close(from_child[1]);
        char a0[] = "curl", a1[] = "--disable", a2[] = "--config", a3[] = "-";
        char* const argv[] = {a0, a1, a2, a3, nullptr};   // --disable: no ~/.curlrc
        ::execvp("curl", argv);
        ::_exit(127);
    }
    ::close(to_child[0]);
    ::close(from_child[1]);
    std::size_t sent = 0;
    while (sent < config.size()) {
        const ssize_t n = ::write(to_child[1], config.data() + sent, config.size() - sent);
        if (n <= 0)
            break;
        sent += static_cast<std::size_t>(n);
    }
    ::close(to_child[1]);
    std::string out;
    char buffer[4096];
    for (;;) {
        const ssize_t n = ::read(from_child[0], buffer, sizeof buffer);
        if (n <= 0)
            break;
        out.append(buffer, static_cast<std::size_t>(n));
        if (out.size() > (8u << 20))
            break;   // no reply this wallet asks for is 8 MiB
    }
    ::close(from_child[0]);
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    for (std::size_t i = 0; i < config.size(); ++i)
        config[i] = 0;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        reply.error = WIFEXITED(status) && WEXITSTATUS(status) == 127 ? "curl is not installed"
                                                                       : "no reply from " + host_of(url) + " (curl exit " +
                                                                             std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + ")";
        return reply;
    }
    const auto nl = out.rfind('\n');
    if (nl == std::string::npos) {
        reply.error = "no reply from " + host_of(url);
        return reply;
    }
    reply.status = std::strtol(out.c_str() + nl + 1, nullptr, 10);
    reply.body = out.substr(0, nl);
    reply.ok = true;
    return reply;
}

}

#endif
