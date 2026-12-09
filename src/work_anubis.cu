#include <work_anubis.h>

#include <cuda/std/span>
#include <cuda/std/cstring>
#include <cuda/std/array>

#include <vendor/bitcoin/crypto/sha256.h>
#include <vendor/bitcoin/compat/endian.h>

#include <sha256.cuh>
#include <utility.cuh>
#include <device_bitmanip.cuh>

#include <iostream>

__host__ __device__ uint hash_countl_zero(cuda::std::span<const uint32_t, 8> hash) {
    uint total_zeroes = 0;
    constexpr int bits_per_chunk = 64;

    for (int i = 0; i < 4; i++) {
        uint64_t chunk = 0;

        // apparently this gets optimised away into a register load because its small
        // which prevents c++ UB due to an unaligned pointer having strict aliasing issues
        chunk = (static_cast<uint64_t>(hash[i * 2]) << 32) | hash[i * 2 + 1]; // word 0 is the most significant

        uint zeroes = cuda::std::countl_zero(chunk);
        total_zeroes += zeroes;

        if (zeroes < bits_per_chunk) break;
    }

    return total_zeroes;
}

uint hash_countl_zero(cuda::std::span<const uint8_t, 32> hash) {
    uint total_zeroes = 0;
    constexpr int bits_per_chunk = 64;

    for (int i = 0; i < 4; i++) {
        uint64_t chunk = 0;

        // apparently this gets optimised away into a register load because its small
        // which prevents c++ UB due to an unaligned pointer having strict aliasing issues
        cuda::std::memcpy(&chunk, &hash[i * 8], sizeof(uint64_t));
        chunk = __builtin_bswap64(chunk); // hash bytes are big-endian; make byte 0 the most significant

        uint zeroes = cuda::std::countl_zero(chunk);
        total_zeroes += zeroes;

        if (zeroes < bits_per_chunk) break;
    }

    return total_zeroes;
}

// SHA-256 digests are the state words written out big-endian, word a first
static std::array<uint8_t, 32> state_to_digest(const struct sha256state& s) {
    const uint32_t words[8] = { s.a, s.b, s.c, s.d, s.e, s.f, s.g, s.h };
    std::array<uint8_t, 32> digest;
    for (int i = 0; i < 8; i++) {
        digest[i * 4 + 0] = static_cast<uint8_t>(words[i] >> 24);
        digest[i * 4 + 1] = static_cast<uint8_t>(words[i] >> 16);
        digest[i * 4 + 2] = static_cast<uint8_t>(words[i] >> 8);
        digest[i * 4 + 3] = static_cast<uint8_t>(words[i]);
    }
    return digest;
}

__device__ bool d_unit_of_work_js(cuda::std::span<const uint8_t> remaining_seed, uint64_t nonce, struct sha256state& partial_state, size_t bits_hashed_so_far, uint difficulty, struct sha256state& out_hash) {
    
    // the nonce is appended to the seed as ASCII decimal digits (matches poc.py: seed + str(i))
    constexpr size_t max_nonce_digits = 20; // digits in UINT64_MAX
    constexpr size_t max_remaining_seed = 64; // seed bytes left over after the full chunks were hashed
    assert(remaining_seed.size() <= max_remaining_seed);

    cuda::std::array<uint8_t, max_remaining_seed + max_nonce_digits> msg;
    if (!remaining_seed.empty())
        cuda::std::memcpy(msg.data(), remaining_seed.data(), remaining_seed.size());

    size_t digits = 1;
    for (uint64_t n = nonce; n >= 10; n /= 10) digits++;

    uint64_t n = nonce;
    for (size_t i = digits; i-- > 0;) {
        msg[remaining_seed.size() + i] = static_cast<uint8_t>('0' + n % 10);
        n /= 10;
    }

    const struct sha256state result = sha256partial(
        cuda::std::span<const uint8_t>(msg.data(), remaining_seed.size() + digits),
        partial_state,
        bits_hashed_so_far
    );

    out_hash = result;

    const cuda::std::array<uint32_t, 8> words = {
        result.a, result.b, result.c, result.d, result.e, result.f, result.g, result.h
    };

    return hash_countl_zero(cuda::std::span<const uint32_t, 8>(words)) >= difficulty;
}

__device__ bool d_unit_of_work_wasm(cuda::std::span<const uint8_t> remaining_seed, uint32_t nonce, struct sha256state& partial_state, size_t bits_hashed_so_far, uint difficulty, bool nonce_is_little_endian, struct sha256state& out_hash) {
    
    // the nonce is appended to the seed as 4 raw bytes, little- or big-endian depending on the seed
    constexpr size_t max_remaining_seed = 64; // seed bytes left over after the full chunks were hashed
    assert(remaining_seed.size() <= max_remaining_seed);

    cuda::std::array<uint8_t, max_remaining_seed + sizeof(uint32_t)> msg;
    if (!remaining_seed.empty())
        cuda::std::memcpy(msg.data(), remaining_seed.data(), remaining_seed.size());

    uint32_t nonce_bits = nonce_is_little_endian ? nonce : swap_endianness(nonce);
    cuda::std::memcpy(&msg[remaining_seed.size()], &nonce_bits, sizeof(uint32_t));
    
    const struct sha256state result = sha256partial(
        cuda::std::span<const uint8_t>(msg.data(), remaining_seed.size() + sizeof(uint32_t)),
        partial_state,
        bits_hashed_so_far
    );

    out_hash = result;

    const cuda::std::array<uint32_t, 8> words = {
        result.a, result.b, result.c, result.d, result.e, result.f, result.g, result.h
    };

    return hash_countl_zero(cuda::std::span<const uint32_t, 8>(words)) >= difficulty;
}

__global__ void k_work_js(
    cuda::std::span<const uint8_t> d_remaining_seed,
    uint64_t d_nonce_begin,
    uint64_t d_nonce_end,
    struct sha256state* d_partial_state,
    size_t d_bits_hashed_so_far,
    uint d_difficulty,
    int* d_found_flag,
    uint64_t* d_found_nonce,
    struct sha256state* d_found_hash
) {
    size_t thread_id = THREAD_ID_1D;
    size_t stride = THREAD_COUNT_IN_GRID_1D;

    // One launch covers the half-open window [d_nonce_begin, d_nonce_end); the host advances the base
    // between launches so each wave is checked densely before the next (see do_anubis_js_gpu).
    for (uint64_t nonce = d_nonce_begin + thread_id; nonce < d_nonce_end; nonce += stride) {
        if (*reinterpret_cast<volatile int*>(d_found_flag)) { // volatile: a real L2 load each iteration. A plain __ldcg is NOT volatile, so -O3 hoists it out of the loop and the found-flag update from other threads is never seen (each thread then keeps hashing until it finds its own solution).
            return;
        }

        struct sha256state hash;
        if (d_unit_of_work_js(d_remaining_seed, nonce, *d_partial_state, d_bits_hashed_so_far, d_difficulty, hash)) {
            int someones_already_found_it = atomicCAS(d_found_flag, false, true);
            if (!someones_already_found_it) {
                *d_found_nonce = nonce;
                *d_found_hash = hash;
            }
            return;
        }
    }
}


__global__ void k_work_wasm(
    cuda::std::span<const uint8_t> d_remaining_seed,
    uint64_t d_nonce_begin,
    uint64_t d_nonce_end,
    struct sha256state* d_partial_state,
    size_t d_bits_hashed_so_far,
    uint d_difficulty,
    bool d_nonce_is_little_endian,
    int* d_found_flag,
    uint64_t* d_found_nonce,
    struct sha256state* d_found_hash
) {
    size_t thread_id = THREAD_ID_1D;
    size_t stride = THREAD_COUNT_IN_GRID_1D;

    // One launch covers the half-open window [d_nonce_begin, d_nonce_end); the host keeps the window
    // inside the 2^32 WASM nonce domain and advances it between launches (see do_anubis_wasm_gpu).
    for (uint64_t nonce = d_nonce_begin + thread_id; nonce < d_nonce_end; nonce += stride) {
        if (*reinterpret_cast<volatile int*>(d_found_flag)) { // volatile: a real L2 load each iteration. A plain __ldcg is NOT volatile, so -O3 hoists it out of the loop and the found-flag update from other threads is never seen (each thread then keeps hashing until it finds its own solution).
            return;
        }

        struct sha256state hash;
        if (d_unit_of_work_wasm(d_remaining_seed, static_cast<uint32_t>(nonce), *d_partial_state, d_bits_hashed_so_far, d_difficulty, d_nonce_is_little_endian, hash)) {
            int someones_already_found_it = atomicCAS(d_found_flag, false, true);
            if (!someones_already_found_it) {
                *d_found_nonce = nonce;
                *d_found_hash = hash;
            }
            return;
        }
    }
}

std::optional<AnubisResult> do_anubis_js_singlethreaded_cpu(const std::span<uint8_t>& seed, uint32_t difficulty) {
    size_t seed_byte_length = seed.end() - seed.begin();
    
    size_t n_full_chunks = seed_byte_length / 64;
    size_t bytes_in_last_chunk = seed_byte_length % 64;

    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), n_full_chunks * 64);
    CSHA256 saved_state = hasher;

    unsigned char hash[32] = {0};

    for (uint64_t nonce = 0; ; nonce++) {
        hasher = saved_state;
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data() + n_full_chunks * 64), bytes_in_last_chunk);

        cuda::std::array<uint8_t, 20> digitbuf = cuda::std::array<uint8_t, 20>();

        size_t digits = 1;
        for (uint64_t n = nonce; n >= 10; n /= 10) digits++;

        uint64_t n = nonce;
        for (size_t i = digits; i-- > 0;) {
            digitbuf[i] = static_cast<uint8_t>('0' + n % 10);
            n /= 10;
        }
        hasher.Write(digitbuf.data(), digits);

        hasher.Finalize(hash);
        if (hash_countl_zero(hash) >= difficulty) {
            return AnubisResult{ nonce, std::to_array(hash) };
        }
        if (nonce == UINT64_MAX) break; // whole 64-bit space searched without a solution
    }

    return std::nullopt;
}

std::optional<AnubisResult> do_anubis_js_gpu(const std::span<uint8_t>& seed, uint32_t difficulty) {
    size_t seed_byte_length = seed.end() - seed.begin();
    
    size_t n_full_chunks = seed_byte_length / 64;
    size_t bytes_in_last_chunk = seed_byte_length % 64;

    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), n_full_chunks * 64);

    // Device buffers allocated once and reused across solves (single GPU solver thread); see the
    // note in do_mCaptcha_gpu. No state carried between calls: flag reset and inputs re-copied.
    static uint8_t* d_remaining_seed_buf = [] { uint8_t* p = nullptr; cudaMalloc(&p, 64); return p; }();
    static struct sha256state* d_partial_state = [] { struct sha256state* p = nullptr; cudaMalloc(&p, sizeof(struct sha256state)); return p; }();
    static int* d_found_flag = [] { int* p = nullptr; cudaMalloc(&p, sizeof(int)); return p; }();
    static uint64_t* d_found_nonce = [] { uint64_t* p = nullptr; cudaMalloc(&p, sizeof(uint64_t)); return p; }();
    static struct sha256state* d_found_hash = [] { struct sha256state* p = nullptr; cudaMalloc(&p, sizeof(struct sha256state)); return p; }();

    if (bytes_in_last_chunk > 0)
        cudaMemcpy(d_remaining_seed_buf, seed.data() + n_full_chunks * 64, bytes_in_last_chunk, cudaMemcpyHostToDevice);
    cudaMemcpy(d_partial_state, &(hasher.s), sizeof(struct sha256state), cudaMemcpyHostToDevice);

    auto d_remaining_seed = cuda::std::span<const uint8_t>(d_remaining_seed_buf, bytes_in_last_chunk);

    static const std::pair<int, int> params = getBestBigKernelLaunchParams(k_work_js);
    const uint64_t window = static_cast<uint64_t>(params.first) * static_cast<uint64_t>(params.second);

    // One wave (grid-size nonces) per launch, advancing a base on the host; the launch boundary is a
    // device-wide barrier so each window is checked densely before the next. A single unbounded
    // launch instead let early blocks race far up their stride sequences, producing non-minimal
    // nonces and massive wasted work. Nonces are 0-based for the JS scheme.
    std::optional<AnubisResult> result = std::nullopt;
    for (uint64_t base = 0; ; base += window) {
        cudaMemset(d_found_flag, 0, sizeof(int));
        k_work_js<<<params.first, params.second>>>(
            d_remaining_seed,
            base,
            base + window,
            d_partial_state,
            n_full_chunks * 64 * 8,
            difficulty,
            d_found_flag,
            d_found_nonce,
            d_found_hash
        );
        cudaDeviceSynchronize();

        int found = 0;
        cudaMemcpy(&found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);
        if (found) {
            uint64_t found_nonce = 0;
            struct sha256state found_hash;
            cudaMemcpy(&found_nonce, d_found_nonce, sizeof(uint64_t), cudaMemcpyDeviceToHost);
            cudaMemcpy(&found_hash, d_found_hash, sizeof(struct sha256state), cudaMemcpyDeviceToHost);
            result = AnubisResult{ found_nonce, state_to_digest(found_hash) };
            break;
        }
        if (base + window < base) break; // 64-bit nonce space exhausted (overflow) with no solution
    }

    return result;
}

std::optional<AnubisResult> do_anubis_wasm_singlethreaded_cpu(const std::span<uint8_t>& seed, uint32_t difficulty) {
    size_t seed_byte_length = seed.end() - seed.begin();
    bool nonce_is_little_endian = seed.empty() ? false : seed[seed.size() - 1] >= 128;
    size_t n_full_chunks = seed_byte_length / 64;
    size_t bytes_in_last_chunk = seed_byte_length % 64;

    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), n_full_chunks * 64);
    CSHA256 saved_state = hasher;

    unsigned char hash[32] = {0};

    // Only the low 4 bytes of the nonce enter the hash, so there are 2^32 distinct inputs;
    // searching past UINT32_MAX would just repeat them. That is the whole search space.
    for (uint64_t nonce = 0; nonce <= UINT32_MAX; nonce++) {
        hasher = saved_state;
        hasher.Write(reinterpret_cast<const unsigned char*>(seed.data() + n_full_chunks * 64), bytes_in_last_chunk);

        uint32_t nonce_bits = nonce_is_little_endian ? static_cast<uint32_t>(nonce) : htobe32_internal(static_cast<uint32_t>(nonce));
        hasher.Write(reinterpret_cast<const unsigned char*>(&nonce_bits), sizeof(uint32_t));

        hasher.Finalize(hash);
        if (hash_countl_zero(hash) >= difficulty) {
            return AnubisResult{ nonce, std::to_array(hash) };
        }
    }

    return std::nullopt;
}

std::optional<AnubisResult> do_anubis_wasm_gpu(const std::span<uint8_t>& seed, uint32_t difficulty) {
    size_t seed_byte_length = seed.end() - seed.begin();
    bool nonce_is_little_endian = seed.empty() ? false : seed[seed.size() - 1] >= 128;

    size_t n_full_chunks = seed_byte_length / 64;
    size_t bytes_in_last_chunk = seed_byte_length % 64;

    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(seed.data()), n_full_chunks * 64);

    // Device buffers allocated once and reused across solves (single GPU solver thread); see the
    // note in do_mCaptcha_gpu. No state carried between calls: flag reset and inputs re-copied.
    static uint8_t* d_remaining_seed_buf = [] { uint8_t* p = nullptr; cudaMalloc(&p, 64); return p; }();
    static struct sha256state* d_partial_state = [] { struct sha256state* p = nullptr; cudaMalloc(&p, sizeof(struct sha256state)); return p; }();
    static int* d_found_flag = [] { int* p = nullptr; cudaMalloc(&p, sizeof(int)); return p; }();
    static uint64_t* d_found_nonce = [] { uint64_t* p = nullptr; cudaMalloc(&p, sizeof(uint64_t)); return p; }();
    static struct sha256state* d_found_hash = [] { struct sha256state* p = nullptr; cudaMalloc(&p, sizeof(struct sha256state)); return p; }();

    if (bytes_in_last_chunk > 0)
        cudaMemcpy(d_remaining_seed_buf, seed.data() + n_full_chunks * 64, bytes_in_last_chunk, cudaMemcpyHostToDevice);
    cudaMemcpy(d_partial_state, &hasher.s, sizeof(struct sha256state), cudaMemcpyHostToDevice);

    auto d_remaining_seed = cuda::std::span<const uint8_t>(d_remaining_seed_buf, bytes_in_last_chunk);

    static const std::pair<int, int> params = getBestBigKernelLaunchParams(k_work_wasm);
    const uint64_t window = static_cast<uint64_t>(params.first) * static_cast<uint64_t>(params.second);
    // Only the low 4 bytes of the nonce enter the hash, so the search domain is the whole 2^32 range;
    // once exhausted with no solution the result is empty.
    constexpr uint64_t domain = 1ULL << 32;

    // One wave per launch, advancing a base on the host; the launch boundary is a device-wide barrier
    // so each window is checked densely before the next (no runaway race up the stride sequences).
    std::optional<AnubisResult> result = std::nullopt;
    for (uint64_t base = 0; base < domain; base += window) {
        cudaMemset(d_found_flag, 0, sizeof(int));
        const uint64_t end = (base + window < domain) ? base + window : domain; // keep inside 2^32
        k_work_wasm<<<params.first, params.second>>>(
            d_remaining_seed,
            base,
            end,
            d_partial_state,
            n_full_chunks * 64 * 8,
            difficulty,
            nonce_is_little_endian,
            d_found_flag,
            d_found_nonce,
            d_found_hash
        );
        cudaDeviceSynchronize();

        int found = 0;
        cudaMemcpy(&found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);
        if (found) {
            uint64_t found_nonce = 0;
            struct sha256state found_hash;
            cudaMemcpy(&found_nonce, d_found_nonce, sizeof(uint64_t), cudaMemcpyDeviceToHost);
            cudaMemcpy(&found_hash, d_found_hash, sizeof(struct sha256state), cudaMemcpyDeviceToHost);
            result = AnubisResult{ found_nonce, state_to_digest(found_hash) };
            break;
        }
    }

    return result;
}