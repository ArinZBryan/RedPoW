#pragma once

#include <optional>
#include <cstdint>
#include <span>
#include <array>

struct AnubisResult {
    uint64_t nonce;
    std::array<uint8_t, 32> hash; // the SHA-256 digest of seed + nonce, in big-endian byte order (as printed in hex)
};

/**
 * @brief Perform the Anubis fast and slow PoW schemes on the CPU using a single thread
 * @param seed The fixed bytes that are part of every hash. This could be either a utf-8 encoded string, or raw bytes
 * @param difficulty The number of zero _bits_ to search for at the start of the hash
 * @returns The nonce that succeeded the difficulty check and its hash. Searches the full 64-bit nonce space.
 */
std::optional<AnubisResult> do_anubis_js_singlethreaded_cpu(const std::span<uint8_t>& seed, uint32_t difficulty);

/**
 * @brief Perform the Anubis fast and slow PoW schemes on the GPU using as many threads as possible
 * @param seed The fixed bytes that are part of every hash. This could be either a utf-8 encoded string, or raw bytes
 * @param difficulty The number of zero _bits_ to search for at the start of the hash
 * @returns The nonce that succeeded the difficulty check and its hash. Searches the full 64-bit nonce space.
 */
std::optional<AnubisResult> do_anubis_js_gpu(const std::span<uint8_t>& seed, uint32_t difficulty);

/**
 * @brief Perform the Anubis WASM SHA256 PoW scheme on the CPU using a single thread
 * @param seed The fixed bytes that are part of every hash. This could be either a utf-8 encoded string, or raw bytes
 * @param difficulty The number of zero _bits_ to search for at the start of the hash (note: bits,
 *        not nibbles like the fast/slow scheme, so the target is much easier for the same number)
 * @returns The nonce that succeeded the difficulty check and its hash, or empty if none exists. The
 *          hash input uses only the low 4 bytes of the nonce, so there are 2^32 distinct inputs;
 *          searching past UINT32_MAX would just repeat them, so that is the whole search space.
 */
std::optional<AnubisResult> do_anubis_wasm_singlethreaded_cpu(const std::span<uint8_t>& seed, uint32_t difficulty);

/**
 * @brief Perform the Anubis WASM SHA256 PoW scheme on the GPU using as many threads as possible
 * @param seed The fixed bytes that are part of every hash. This could be either a utf-8 encoded string, or raw bytes
 * @param difficulty The number of zero _bits_ to search for at the start of the hash (note: bits,
 *        not nibbles like the fast/slow scheme, so the target is much easier for the same number)
 * @returns The nonce that succeeded the difficulty check and its hash, or empty if none exists. The
 *          hash input uses only the low 4 bytes of the nonce, so there are 2^32 distinct inputs;
 *          searching past UINT32_MAX would just repeat them, so that is the whole search space.
 */
std::optional<AnubisResult> do_anubis_wasm_gpu(const std::span<uint8_t>& seed, uint32_t difficulty);