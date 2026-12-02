#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_adapters.hpp>
#include <span>
#include <array>
#include <vector>
#include <string>
#include <random>
#include <optional>

#include <bit>

#include <vendor/bitcoin/crypto/sha256.h>
#include <generators.h>
#include <count_zeroes.h>
#include <work_anubis.h>

// The CPU search is sequential, so it returns the minimal valid nonce deterministically; those
// golden nonces stay as exact regression anchors. The GPU returns the first nonce any thread finds
// (nondeterministic now that the full nonce space is searched), so GPU tests check the returned
// nonce is a genuine solution: re-hash seed+nonce and confirm it has >= difficulty leading zero
// bits and matches the reported hash.
static void requireValidAnubisJs(std::span<const uint8_t> seed, const std::optional<AnubisResult>& res, uint32_t difficulty) {
    REQUIRE(res.has_value());
    unsigned char hash[32] = {0};
    std::string nonce_str = std::to_string(res->nonce);
    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
    hasher.Write(reinterpret_cast<const unsigned char*>(nonce_str.data()), nonce_str.size());
    hasher.Finalize(hash);
    REQUIRE(hash_countl_zero(hash) >= difficulty);
    REQUIRE(std::to_array(hash) == res->hash);
}


TEST_CASE("A1-CPU: Zero difficulty", "[AnubisJS][CPU]") {
    std::string seed = "seed";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 0);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 0);
}
TEST_CASE("A1-GPU: Zero difficulty", "[AnubisJS][GPU]") {
    std::string seed = "seed";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 0);
    requireValidAnubisJs(seed_span, res, 0);
}
TEST_CASE("A4-CPU: Difficulty not multiple of four", "[AnubisJS][CPU]") {
    std::string seed = "seed";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 13);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 2846);
}
TEST_CASE("A4-GPU: Difficulty not multiple of four", "[AnubisJS][GPU]") {
    std::string seed = "seed";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 13);
    requireValidAnubisJs(seed_span, res, 13);
}
TEST_CASE("A5-CPU: Empty seed", "[AnubisJS][CPU]") {
    std::string seed = "";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 88484);
}
TEST_CASE("A5-GPU: Empty seed", "[AnubisJS][GPU]") {
    std::string seed = "";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}
TEST_CASE("A6-CPU: One block seed", "[AnubisJS][CPU]") {
    std::string seed = "092136e376e17ab5843512b0633bcbf7ded1e5053db3335ac42a13b256075c65";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 115148);
}
TEST_CASE("A6-GPU: One block seed", "[AnubisJS][GPU]") {
    std::string seed = "092136e376e17ab5843512b0633bcbf7ded1e5053db3335ac42a13b256075c65";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}
TEST_CASE("A7-CPU: Padding boundary crossed during search", "[AnubisJS][CPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 12);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 4043);
}
TEST_CASE("A7-GPU: Padding boundary crossed during search", "[AnubisJS][GPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 12);
    requireValidAnubisJs(seed_span, res, 12);
}
TEST_CASE("A8-CPU: Always needs two final blocks", "[AnubisJS][CPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 12);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 9465);
}
TEST_CASE("A8-GPU: Always needs two final blocks", "[AnubisJS][GPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 12);
    requireValidAnubisJs(seed_span, res, 12);
}
TEST_CASE("A9-CPU: Multi-block seed with leftover bytes", "[AnubisJS][CPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 59281);
}
TEST_CASE("A9-GPU: Always Needs Two Final Blocks", "[AnubisJS][GPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}
TEST_CASE("A10-CPU: Two block seed", "[AnubisJS][CPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 6881);
}
TEST_CASE("A10-GPU: Two block seed", "[AnubisJS][GPU]") {
    std::string seed = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}
TEST_CASE("A11-CPU: Non-UTF-8 bytes", "[AnubisJS][CPU]") {
    std::vector<uint8_t> seed = {0x00, 0xff, 0x80, 0x0a};
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 20335);
}
TEST_CASE("A11-GPU: Non-UTF-8 bytes", "[AnubisJS][GPU]") {
    std::vector<uint8_t> seed = {0x00, 0xff, 0x80, 0x0a};
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}
TEST_CASE("A12-CPU: Multi-byte UTF-8", "[AnubisJS][CPU]") {
    std::string seed = "héllo wörld";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_singlethreaded_cpu(seed_span, 16);
    REQUIRE(res.has_value());
    REQUIRE(res->nonce == 48765);
}
TEST_CASE("A12-GPU: Multi-byte UTF-8", "[AnubisJS][GPU]") {
    std::string seed = "héllo wörld";
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 16);
    requireValidAnubisJs(seed_span, res, 16);
}

TEST_CASE("P1a", "[AnubisJS][GPU]") {
    auto seed = GENERATE(take(10, randomBytes(1, 256)));
    auto seed_span = std::span<uint8_t>(seed);
    auto res = do_anubis_js_gpu(seed_span, 12);
    if (res.has_value()) {
        unsigned char hash[32] = {0};

        std::string nonce_to_string = std::to_string(res->nonce);

        CSHA256 hasher = CSHA256();
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
        hasher.Write(reinterpret_cast<const unsigned char*>(nonce_to_string.data()), nonce_to_string.size());
        hasher.Finalize(hash);
        
        REQUIRE(hash_countl_zero(hash) >= 12);
        REQUIRE(std::to_array(hash) == res->hash);
    }
}
TEST_CASE("P1b", "[AnubisJS][GPU]") {
    auto seed = GENERATE(take(10, randomUTF8String(1, 256)));
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 12);
    if (res.has_value()) {
        unsigned char hash[32] = {0};

        std::string nonce_to_string = std::to_string(res->nonce);

        CSHA256 hasher = CSHA256();
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
        hasher.Write(reinterpret_cast<const unsigned char*>(nonce_to_string.data()), nonce_to_string.size());
        hasher.Finalize(hash);
        
        REQUIRE(hash_countl_zero(hash) >= 12);
        REQUIRE(std::to_array(hash) == res->hash);
    }
}
TEST_CASE("P1c", "[AnubisJS][GPU]") {
    auto seed = GENERATE(take(10, randomString(1, 256, U"0123456789abcdefghijklmnopqrstuvwyxzABCDEFGHIJKLMNOPQRSTUVWYXZ!\"£$%^&*()-_=+[{}];:'@#~,<.>/?¬`|\\")));
    auto seed_span = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seed.data()), seed.size());
    auto res = do_anubis_js_gpu(seed_span, 12);
    if (res.has_value()) {
        unsigned char hash[32] = {0};

        std::string nonce_to_string = std::to_string(res->nonce);

        CSHA256 hasher = CSHA256();
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), seed.size());
        hasher.Write(reinterpret_cast<const unsigned char*>(nonce_to_string.data()), nonce_to_string.size());
        hasher.Finalize(hash);
        
        REQUIRE(hash_countl_zero(hash) >= 12);
        REQUIRE(std::to_array(hash) == res->hash);
    }
}
TEST_CASE("P1d", "[AnubisJS][GPU]") {
    auto seed = GENERATE(take(10, randomBytes(1, 256)));
    auto seed_span = std::span<uint8_t>(seed);
    auto res_gpu = do_anubis_js_gpu(seed_span, 12);
    auto res_cpu = do_anubis_js_singlethreaded_cpu(seed_span, 12);
    REQUIRE(res_gpu.has_value() == res_cpu.has_value());
    if (res_cpu.has_value()) {
        REQUIRE(res_cpu->nonce <= res_gpu->nonce);
        if (res_cpu->nonce == res_gpu->nonce) {
            REQUIRE(res_cpu->hash == res_gpu->hash);
        }
    }
}
TEST_CASE("P2a: No state carried between calls", "[AnubisJS][GPU]") {
    // Two different seeds: if the GPU leaked a previous call's result (stale found-flag/nonce in the
    // reused device buffers), res2 would carry seedA's solution, which is almost certainly invalid
    // for seedB, so the property check would fail.
    std::string seedA = "seed-one";
    std::string seedB = "seed-two-different";
    auto spanA = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seedA.data()), seedA.size());
    auto spanB = std::span<uint8_t>(reinterpret_cast<uint8_t*>(seedB.data()), seedB.size());

    auto res1 = do_anubis_js_gpu(spanA, 16);
    requireValidAnubisJs(spanA, res1, 16);

    auto res2 = do_anubis_js_gpu(spanB, 16);
    requireValidAnubisJs(spanB, res2, 16);
}