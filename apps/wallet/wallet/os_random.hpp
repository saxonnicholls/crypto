//
//  os_random.hpp
//  snicholls-crypto
//
//  Copyright 2010-2026 Saxon Herschel Nicholls
//

// The operating system's random generator behind core's random_source contract (`fill`, a std::errc back).
//
// A stand-in. In the snicholls family the operating system belongs to ts-moveables, whose source is the one to use
// in a program that can pin it; this library pins core only, so its own wallet carries these few lines. It fails
// closed: any error, and an all-zero answer for 16 bytes or more, is a failure, never a weak key.

#ifndef snicholls_crypto_apps_wallet_os_random_hpp
#define snicholls_crypto_apps_wallet_os_random_hpp

#include <snicholls/core/concepts/random_source.hpp>

#include <cstddef>
#include <system_error>

#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif

namespace snicholls::wallet {

struct os_random_source {
    std::errc fill(std::byte* data, std::size_t size) noexcept
    {
        std::size_t done = 0;
        while (done < size) {
            const std::size_t chunk = size - done < 256 ? size - done : 256;   // getentropy takes at most 256 bytes
            if (::getentropy(data + done, chunk) != 0)
                return std::errc::io_error;
            done += chunk;
        }
        if (size >= 16) {
            unsigned char any = 0;
            for (std::size_t i = 0; i < size; ++i)
                any = static_cast<unsigned char>(any | static_cast<unsigned char>(data[i]));
            if (any == 0)
                return std::errc::io_error;
        }
        return std::errc{};
    }
};

static_assert(snicholls::random_source_like<os_random_source>);

}

#endif
