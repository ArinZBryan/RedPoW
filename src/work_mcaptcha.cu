#include <work_mcaptcha.h>

#include <cuda/std/span>
#include <cuda/std/cstring>
#include <cuda/std/array>
#include <cuda/std/limits>

#include <cassert>

#include <vendor/bitcoin/crypto/sha256.h>

#include <sha256.cuh>
#include <utility.cuh>


constexpr __uint128_t uint128_max = cuda::std::numeric_limits<__uint128_t>::max();

constexpr __uint128_t threshold(uint32_t difficultyFactor) {
	// "get_difficulty" in mcaptcha_pow_sha256; integer (floor) division
	return uint128_max - (uint128_max / difficultyFactor);
}

std::optional<mCaptchaResult> do_mCaptcha_singlethreaded_cpu(std::u8string_view salt, std::u8string_view phrase, uint32_t difficulty) {
    assert(phrase.size() == 32);    // mCaptcha enforces that the phrase is a 32-character utf-8 alphanumeric string

    if (difficulty == 0) { return std::nullopt; }
    const size_t total_length = salt.size() + sizeof(uint64_t) + phrase.size();
    constexpr uint64_t phrase_length = 32;
    const __uint128_t target = threshold(difficulty);

    unsigned char hash[32] = {0};
    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(salt.data()), salt.size());
    hasher.Write(reinterpret_cast<const unsigned char*>(&phrase_length), sizeof(uint64_t));
    hasher.Write(reinterpret_cast<const unsigned char*>(phrase.data()), 32);
    CSHA256 saved_state = hasher;

    uint64_t nonce = 0;
    __uint128_t s = 0;
    // Search the whole 64-bit space; `nonce != 0` stops the loop if it ever wraps around.
    for (nonce = 1; nonce != 0; nonce++) {
        hasher = saved_state;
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
        // the score is the first 16 bytes of the digest read as a big-endian integer
        s = 0;
        for (size_t i = 0; i < 16; i++) s = (s << 8) | hash[i];
        if (s >= target) {
            return mCaptchaResult{ nonce, s };
        }
    }
    return std::nullopt;
}

__device__ std::optional<__uint128_t> d_unit_of_work(cuda::std::span<const uint8_t> remaining_seed, uint64_t nonce, struct sha256state& partial_state, size_t bits_hashed_so_far, __uint128_t target) {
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

    /*const cuda::std::array<uint32_t, 8> words = {
        result.a, result.b, result.c, result.d, result.e, result.f, result.g, result.h
    };*/

    __uint128_t upper_bits = 0;
    // words is a big endian 256 bit number
    // convert the upper 128 bits to a little endian integer
    upper_bits =
        static_cast<__uint128_t>(result.d)       | 
        static_cast<__uint128_t>(result.c) << 32 | 
        static_cast<__uint128_t>(result.b) << 64 | 
        static_cast<__uint128_t>(result.a) << 96;

    if (upper_bits >= target /*&& upper_bits != static_cast<__uint128_t>(0)*/) {
        return upper_bits;
    }
    return std::nullopt;
}



__global__ void k_work(
    cuda::std::span<const uint8_t> d_remaining_seed,
    uint64_t d_nonce_begin,
    uint64_t d_nonce_end,
    struct sha256state* d_partial_state,
    size_t d_bits_hashed_so_far,
    __uint128_t d_target,
    int* d_found_flag,
    struct mCaptchaResult* d_found_nonce
) {
    size_t thread_id = THREAD_ID_1D;
    size_t stride = THREAD_COUNT_IN_GRID_1D;

    // One launch covers the half-open window [d_nonce_begin, d_nonce_end). With a window of exactly
    // one grid's worth of nonces, each thread checks a single nonce and the whole window is covered
    // densely; the host advances the window between launches (a device-wide barrier).
    for (uint64_t nonce = d_nonce_begin + thread_id; nonce < d_nonce_end; nonce += stride) {
        if (*reinterpret_cast<volatile int*>(d_found_flag)) { // volatile: a real L2 load each iteration. A plain __ldcg is NOT volatile, so -O3 hoists it out of the loop and the found-flag update from other threads is never seen (each thread then keeps hashing until it finds its own solution).
            return;
        }

        std::optional<__uint128_t> work_result = d_unit_of_work(d_remaining_seed, nonce, *d_partial_state, d_bits_hashed_so_far, d_target);
        if (work_result.has_value()) {
            int someones_already_found_it = atomicCAS(d_found_flag, false, true);
            if (!someones_already_found_it) {
                *d_found_nonce = mCaptchaResult{nonce, work_result.value()};
            }
            return;
        }
    }
}



std::optional<struct mCaptchaResult> do_mCaptcha_gpu(std::u8string_view salt, std::u8string_view phrase, uint32_t difficulty) {
    assert(phrase.size() == 32);    // mCaptcha enforces that the phrase is a 32-character utf-8 alphanumeric string
    if (difficulty == 0) { return std::nullopt; }

    const size_t total_length = salt.size() + sizeof(uint64_t) + phrase.size();
    const size_t no_full_chunks = total_length / 64;
    const size_t bytes_in_last_chunk = total_length % 64;
    constexpr uint64_t phrase_length = 32; 
    const __uint128_t target = threshold(difficulty);

    CSHA256 hasher = CSHA256();
    hasher.Write(reinterpret_cast<const unsigned char*>(salt.data()), salt.size());
    hasher.Write(reinterpret_cast<const unsigned char*>(&phrase_length), sizeof(uint64_t));
    hasher.Write(reinterpret_cast<const unsigned char*>(phrase.data()), 32);

    // Device buffers allocated once and reused across solves (the GPU solver runs on a single
    // thread). This removes the per-call cudaMallocManaged/cudaFree and managed-memory page
    // migration that dominated low-difficulty solves. No state is carried between calls: the found
    // flag is reset and the inputs are re-copied every call (guarded by test P2c). The remaining
    // seed is always < 64 bytes (full 64-byte chunks are folded into the partial state on the CPU).
    static uint8_t* d_remaining_seed_buf = [] { uint8_t* p = nullptr; cudaMalloc(&p, 64); return p; }();
    static struct sha256state* d_partial_state = [] { struct sha256state* p = nullptr; cudaMalloc(&p, sizeof(struct sha256state)); return p; }();
    static int* d_found_flag = [] { int* p = nullptr; cudaMalloc(&p, sizeof(int)); return p; }();
    static struct mCaptchaResult* d_found_result = [] { struct mCaptchaResult* p = nullptr; cudaMalloc(&p, sizeof(struct mCaptchaResult)); return p; }();

    if (bytes_in_last_chunk > 0)
        cudaMemcpy(d_remaining_seed_buf, &hasher.buf, bytes_in_last_chunk, cudaMemcpyHostToDevice);
    cudaMemcpy(d_partial_state, &hasher.s, sizeof(struct sha256state), cudaMemcpyHostToDevice);

    auto d_remaining_seed = cuda::std::span<const uint8_t>(d_remaining_seed_buf, bytes_in_last_chunk);

    // Launch parameters depend only on the kernel, so compute them once.
    static const std::pair<int, int> params = getBestBigKernelLaunchParams(k_work);
    const uint64_t window = static_cast<uint64_t>(params.first) * static_cast<uint64_t>(params.second);

    // Search one wave (grid-size nonces) per launch, advancing a base offset on the host. The launch
    // boundary acts as a device-wide barrier, so every nonce in [base, base + window) is checked
    // before the next wave starts. A single unbounded launch instead let early-scheduled blocks race
    // far up their sparse stride sequences while low nonces went unchecked, producing hugely
    // non-minimal nonces and ~window-times wasted work. mCaptcha nonces are 1-based, so base starts at 1.
    std::optional<struct mCaptchaResult> result = std::nullopt;
    for (uint64_t base = 1; ; base += window) {
        cudaMemset(d_found_flag, 0, sizeof(int));
        k_work<<<params.first, params.second>>>(
            d_remaining_seed,
            base,
            base + window,
            d_partial_state,
            no_full_chunks * 64 * 8,
            target,
            d_found_flag,
            d_found_result
        );
        cudaDeviceSynchronize();

        int found = 0;
        cudaMemcpy(&found, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost);
        if (found) {
            struct mCaptchaResult r;
            cudaMemcpy(&r, d_found_result, sizeof(struct mCaptchaResult), cudaMemcpyDeviceToHost);
            result = r;
            break;
        }
        if (base + window < base) break; // 64-bit nonce space exhausted (overflow) with no solution
    }

    return result;
}