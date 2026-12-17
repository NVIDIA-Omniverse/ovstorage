// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace ovstorage::usd_resolver::capi
{

// Streaming SHA-256 for reading PE identities on non-Windows hosts.
class Sha256
{
public:
    bool update(std::string_view bytes)
    {
        length_ += bytes.size();
        while (!bytes.empty())
        {
            const auto take = std::min(bytes.size(), block_.size() - used_);
            std::memcpy(block_.data() + used_, bytes.data(), take);
            bytes.remove_prefix(take);
            used_ += take;
            if (used_ == block_.size())
            {
                compress();
                used_ = 0;
            }
        }
        return true;
    }

    bool finish(std::array<unsigned char, 32>& digest)
    {
        block_[used_++] = 0x80;
        std::fill(block_.begin() + used_, block_.end(), 0);
        if (used_ > 56)
        {
            compress();
            block_.fill(0);
        }
        const std::uint64_t bits = length_ * 8;
        for (unsigned i = 0; i < 8; ++i)
            block_[63 - i] = static_cast<unsigned char>(bits >> (8 * i));
        compress();
        for (std::size_t i = 0; i < digest.size(); ++i)
            digest[i] = static_cast<unsigned char>(state_[i / 4] >> (24 - 8 * (i % 4)));
        return true;
    }

private:
    static std::uint32_t rotateRight(std::uint32_t word, unsigned shift)
    {
        return (word >> shift) | (word << (32 - shift));
    }

    void compress()
    {
        static constexpr std::uint32_t constants[] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };
        std::uint32_t words[64];
        for (unsigned i = 0; i < 16; ++i)
        {
            const auto* bytes = block_.data() + 4 * i;
            words[i] = (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
                       (std::uint32_t{bytes[2]} << 8) | bytes[3];
        }
        for (unsigned i = 16; i < 64; ++i)
        {
            const auto x = words[i - 15];
            const auto y = words[i - 2];
            const auto s0 = rotateRight(x, 7) ^ rotateRight(x, 18) ^ (x >> 3);
            const auto s1 = rotateRight(y, 17) ^ rotateRight(y, 19) ^ (y >> 10);
            words[i] = words[i - 16] + s0 + words[i - 7] + s1;
        }

        auto [a, b, c, d, e, f, g, h] = state_;
        for (unsigned i = 0; i < 64; ++i)
        {
            const auto choose = (e & f) ^ (~e & g);
            const auto majority = (a & b) ^ (a & c) ^ (b & c);
            const auto t1 = h + (rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25)) +
                            choose + constants[i] + words[i];
            const auto t2 = (rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22)) + majority;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f,
                                        0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<unsigned char, 64> block_{};
    std::size_t used_ = 0;
    std::uint64_t length_ = 0;
};

} // namespace ovstorage::usd_resolver::capi
