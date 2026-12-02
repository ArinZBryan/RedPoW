#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_adapters.hpp>

#include <span>
#include <array>
#include <optional>
#include <string>

#include <vendor/bitcoin/crypto/sha256.h>
#include <vendor/bitcoin/compat/endian.h>
#include <work_anubis.h>
#include <count_zeroes.h>
#include <generators.h>

// CPU tests keep their exact golden nonces (the sequential search is deterministic). The GPU
// returns the first nonce any thread finds, so GPU tests check the returned nonce is a real
// solution: re-hash seed+nonce (with the WASM endianness rule) and confirm >= difficulty leading
// zero bits and a matching hash. This also implicitly validates the endianness handling.
static void requireValidAnubisWasm(std::span<const uint8_t> seed, const std::optional<AnubisResult>& res, uint32_t difficulty) {
    REQUIRE(res.has_value());
    unsigned char hash[32] = {0};
    bool nonce_is_little_endian = !seed.empty() && seed[seed.size() - 1] >= 128;
    uint32_t nonce_bits = nonce_is_little_endian ? static_cast<uint32_t>(res->nonce)
                                                 : htobe32(static_cast<uint32_t>(res->nonce));
    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
    hasher.Write(reinterpret_cast<const unsigned char*>(&nonce_bits), sizeof(uint32_t));
    hasher.Finalize(hash);
    REQUIRE(hash_countl_zero(hash) >= difficulty);
    REQUIRE(std::to_array(hash) == res->hash);
}

TEST_CASE("W1a-CPU: Big-endian nonce", "[AnubisWASM][CPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0x7f};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    CHECK_FALSE(res->nonce == 23148);
    REQUIRE(res->nonce == 13489);
}
TEST_CASE("W1a-GPU: Big-endian nonce", "[AnubisWASM][GPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0x7f};
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W1b-CPU: Little-endian nonce", "[AnubisWASM][CPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0xef};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 82496);
}
TEST_CASE("W1b-GPU: Little-endian nonce", "[AnubisWASM][GPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0xef};
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W2-CPU: Endianness threshold", "[AnubisWASM][CPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0x80};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    CHECK_FALSE(res->nonce == 17022);
    REQUIRE(res->nonce == 296575);
}
TEST_CASE("W2-GPU: Endianness threshold", "[AnubisWASM][GPU]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0x80};
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("A13-CPU: Empty seed", "[AnubisWASM][CPU]") {
    std::span<uint8_t> seed{};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 129544);
}
TEST_CASE("A13-GPU: Empty seed", "[AnubisWASM][GPU]") {
    std::span<uint8_t> seed{};
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W3-CPU: 32-byte raw challenge", "[AnubisWASM][CPU]") {
    uint8_t seed[] = {0x09, 0x21, 0x36, 0xe3, 0x76, 0xe1, 0x7a, 0xb5, 0x84, 0x35, 0x12, 0xb0, 0x63, 0x3b, 0xcb, 0xf7, 0xde, 0xd1, 0xe5, 0x05, 0x3d, 0xb3, 0x33, 0x5a, 0xc4, 0x2a, 0x13, 0xb2, 0x56, 0x07, 0x5c, 0x65};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 50122);
}
TEST_CASE("W3-GPU: 32-byte raw challenge", "[AnubisWASM][GPU]") {
    uint8_t seed[] = {0x09, 0x21, 0x36, 0xe3, 0x76, 0xe1, 0x7a, 0xb5, 0x84, 0x35, 0x12, 0xb0, 0x63, 0x3b, 0xcb, 0xf7, 0xde, 0xd1, 0xe5, 0x05, 0x3d, 0xb3, 0x33, 0x5a, 0xc4, 0x2a, 0x13, 0xb2, 0x56, 0x07, 0x5c, 0x65};
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W4-CPU: Padding boundary", "[AnubisWASM][CPU]") {
    std::array<uint8_t, 52> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 16274);
}
TEST_CASE("W4-GPU: Padding boundary", "[AnubisWASM][GPU]") {
    std::array<uint8_t, 52> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W5-CPU: Leftover bytes", "[AnubisWASM][CPU]") {
    std::array<uint8_t, 61> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 21269);
}
TEST_CASE("W5-GPU: Leftover bytes", "[AnubisWASM][GPU]") {
    std::array<uint8_t, 61> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
TEST_CASE("W6-CPU: One block seed", "[AnubisWASM][CPU]") {
    std::array<uint8_t, 64> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 16);

    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 30613);
}
TEST_CASE("W6-GPU: One block seed", "[AnubisWASM][GPU]") {
    std::array<uint8_t, 64> seed;
    seed.fill(0x01);
    auto res = do_anubis_wasm_gpu(seed, 16);
    requireValidAnubisWasm(seed, res, 16);
}
/*TEST_CASE("A15-CPU: Full range with no solution", "[AnubisWASM][CPU][.slow]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0xef};
    auto res = do_anubis_wasm_singlethreaded_cpu(seed, 64);
    REQUIRE_FALSE(res.has_value());
}*/
TEST_CASE("A15-GPU: Full range with no solution", "[AnubisWASM][GPU][.slow]") {
    uint8_t seed[] = {0xde, 0xad, 0xbe, 0xef};
    auto res = do_anubis_wasm_gpu(seed, 64);
    REQUIRE_FALSE(res.has_value());
}

TEST_CASE("P1e", "[AnubisWASM][GPU]") {
    auto seed = GENERATE(take(10, randomBytes(1, 256)));
    auto seed_span = std::span<uint8_t>(seed);
    auto res = do_anubis_wasm_gpu(seed_span, 12);
    if (res.has_value()) {
        unsigned char hash[32] = {0};

        bool nonce_is_little_endian = seed_span[seed_span.size() - 1] >= 128;
        uint32_t nonce_bits = nonce_is_little_endian ? static_cast<uint32_t>(res->nonce) : htobe32(static_cast<uint32_t>(res->nonce));

        CSHA256 hasher = CSHA256();
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
        hasher.Write(reinterpret_cast<const unsigned char*>(&nonce_bits), sizeof(uint32_t));
        hasher.Finalize(hash);

        REQUIRE(hash_countl_zero(hash) >= 12);
        REQUIRE(std::to_array(hash) == res->hash);
    }
}
TEST_CASE("P1f", "[AnubisWASM][GPU]") {
    auto seed = GENERATE(take(10, randomBytes(1, 256)));
    auto seed_span = std::span<uint8_t>(seed);
    auto res_gpu = do_anubis_wasm_gpu(seed_span, 12);
    auto res_cpu = do_anubis_wasm_singlethreaded_cpu(seed_span, 12);
    REQUIRE(res_gpu.has_value() == res_cpu.has_value());
    if (res_cpu.has_value()) {
        REQUIRE(res_cpu->nonce <= res_gpu->nonce);
        if (res_cpu->nonce == res_gpu->nonce) {
            REQUIRE(res_cpu->hash == res_gpu->hash);
        }
    }
}
TEST_CASE("P2b: No state carried between calls", "[AnubisWASM][GPU]") {
    // Two different seeds (and endiannesses): a leaked previous result would be invalid for the
    // second seed, failing its property check. (0xef >= 128 => little-endian; 0x78 < 128 => big.)
    uint8_t seedA[] = {0xde, 0xad, 0xbe, 0xef};
    uint8_t seedB[] = {0x12, 0x34, 0x56, 0x78};

    auto res1 = do_anubis_wasm_gpu(seedA, 16);
    requireValidAnubisWasm(seedA, res1, 16);

    auto res2 = do_anubis_wasm_gpu(seedB, 16);
    requireValidAnubisWasm(seedB, res2, 16);
}