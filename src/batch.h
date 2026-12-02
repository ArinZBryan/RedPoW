#pragma once

// A protocol-agnostic staged pipeline for running many proof-of-work "accesses" concurrently.
//
// Each access is modelled as a batch::Job: a little state machine that alternates between
// NETWORK requests (driven over a cpr::Session) and a SOLVE step (pure CPU/GPU compute).
// The engine moves jobs between two queues:
//
//   netQ  --(network driver thread, cpr::MultiPerform)-->  handleResponse()  --+
//     ^                                                                        |
//     |                                                                        v
//   (back for the next request)                                            solveQ
//     ^                                                                        |
//     +----------------(solver thread/s, solve())------------------------------+
//
// The single network-driver thread issues up to `concurrency` requests at once via the
// libcurl multi interface, so network parallelism is decoupled from the thread count.
// A dedicated solver stage (one thread for the GPU, a pool for the CPU) drains solveQ,
// so compute overlaps with network I/O instead of blocking it.
//
// This Job interface is deliberately I/O-model-agnostic: the "Option 2" fully-streaming
// curl_multi event loop can drive the exact same jobs by swapping only the engine internals.

#include <memory>
#include <string>
#include <functional>
#include <cstdint>
#include <iosfwd>

#include <cpr/cpr.h>
#include <cpr/multiperform.h>

namespace batch {

enum class Stage {
    Request, // the job wants to perform a network request next
    Solve,   // the job wants to run the CPU/GPU solver next
    Done,    // the job has finished (see `success`)
};

class Job {
public:
    // The job's own session (own cookie jar, own curl easy handle, own connection cache).
    // The engine hands this to cpr::MultiPerform; the job configures it in prepareRequest().
    std::shared_ptr<cpr::Session> session;

    // Filled in once the job reaches Stage::Done.
    bool success = false;
    std::string error;

    // Sum of cpr's per-request wall-clock latency for this job's requests (seconds).
    double network_seconds = 0.0;

    // Approximate number of hashes this job's solver examined (the winning nonce: exact for the
    // single-threaded CPU search, a close proxy for the GPU grid-stride search). Set by solve().
    uint64_t solve_hashes = 0;

    virtual ~Job() = default;

    // What does the job need next? Consulted after each handleResponse()/solve().
    virtual Stage stage() const = 0;

    // Precondition: stage() == Request. Configure `session` (URL, body, headers) for the
    // next request and return the HTTP method the engine should use for it.
    virtual cpr::MultiPerform::HttpMethod prepareRequest() = 0;

    // Precondition: a request prepared above has completed. Consume `resp` and advance the
    // job's internal state. Throw std::exception on failure (the engine marks the job failed).
    virtual void handleResponse(cpr::Response& resp) = 0;

    // Precondition: stage() == Solve. Run the proof-of-work solver (no network). `gpu`
    // selects the accelerated path. Throw std::exception on failure.
    virtual void solve(bool gpu) = 0;
};

using JobFactory = std::function<std::unique_ptr<Job>()>;

struct Options {
    unsigned long count = 1;      // total number of accesses to attempt
    unsigned concurrency = 64;    // max simultaneous network requests (MultiPerform group size)
    unsigned cpu_threads = 1;     // solver threads when gpu == false
    unsigned long window = 0;     // max jobs alive at once; 0 => auto
    unsigned long max_pending_solves = 0; // cap on jobs awaiting/at solve (prefetch depth); 0 => unlimited
    bool gpu = false;             // use the GPU solver
    std::string label = "batch";  // used in per-failure log lines
    bool verbose = false;         // log each failure to stderr
};

struct Metrics {
    unsigned long attempted = 0;
    unsigned long succeeded = 0;
    unsigned long failed = 0;
    double wall_seconds = 0.0;

    // Network
    unsigned long requests = 0;         // total HTTP requests issued
    double request_elapsed_sum = 0.0;   // sum of per-request latencies (seconds)
    double net_busy_seconds = 0.0;      // time the network driver spent inside MultiPerform

    // Solver
    unsigned long solves = 0;           // total solve() calls
    double solve_seconds = 0.0;         // total solver busy time (summed across solver threads)
    unsigned solve_threads = 1;
    unsigned long long hashes = 0;      // total hashes examined (sum of winning nonces, approx)

    void print(std::ostream& os) const;
};

// Run `opts.count` accesses, creating jobs via `factory`. Blocks until every access finishes.
Metrics run(const Options& opts, const JobFactory& factory);

} // namespace batch
