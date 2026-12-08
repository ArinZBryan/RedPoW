#include <batch.h>

#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <mutex>
#include <ostream>
#include <thread>
#include <unordered_map>
#include <vector>
#include <format>
#include <iostream>

namespace batch {

namespace {
using clock = std::chrono::steady_clock;
double secondsSince(clock::time_point t0) {
    return std::chrono::duration<double>(clock::now() - t0).count();
}
} // namespace

std::string humanBytes(unsigned long long bytes) {
    const double b = static_cast<double>(bytes);
    if (b >= 1024.0 * 1024.0 * 1024.0) return std::format("{:.2f} GiB", b / (1024.0 * 1024.0 * 1024.0));
    if (b >= 1024.0 * 1024.0) return std::format("{:.2f} MiB", b / (1024.0 * 1024.0));
    if (b >= 1024.0) return std::format("{:.2f} KiB", b / 1024.0);
    return std::format("{} B", bytes);
}

uint64_t requestBytesSent(cpr::Session& session) {
    CURL* h = session.GetCurlHolder()->handle;
    if (h == nullptr)
        return 0;
    uint64_t total = 0;
    long request_size = 0; // request line + headers actually sent (sums followed redirects)
    if (curl_easy_getinfo(h, CURLINFO_REQUEST_SIZE, &request_size) == CURLE_OK && request_size > 0)
        total += static_cast<uint64_t>(request_size);
    curl_off_t upload = 0; // request body bytes uploaded
    if (curl_easy_getinfo(h, CURLINFO_SIZE_UPLOAD_T, &upload) == CURLE_OK && upload > 0)
        total += static_cast<uint64_t>(upload);
    return total;
}

Metrics run(const Options& opts, const JobFactory& factory) {
    Metrics m;
    const unsigned long count = opts.count;
    if (count == 0)
        return m;

    const unsigned concurrency = std::max(1u, opts.concurrency);
    const unsigned solve_threads = opts.gpu ? 1u : std::max(1u, opts.cpu_threads);
    m.solve_threads = solve_threads;

    // Keep enough jobs alive to feed fetch, solve and submit stages at once, but bound it so a
    // huge --count doesn't allocate millions of sessions. Never fewer than one wave's worth.
    unsigned long window = opts.window;
    if (window == 0)
        window = static_cast<unsigned long>(concurrency) * 4 + solve_threads;
    window = std::max<unsigned long>(window, concurrency);
    window = std::min<unsigned long>(window, count);

    // Back-pressure: cap how many jobs may be admitted but not yet past their solve. Server-issued
    // challenges (mCaptcha config, Anubis challenge) start a TTL clock, so prefetching more of them
    // than a slow solver can drain before expiry just wastes them. 0 = unlimited (no back-pressure;
    // best for the network-bound regime, where solves are instant and nothing expires). When set,
    // keep it >= solve threads so the solver pool never starves.
    unsigned long max_pending = opts.max_pending_solves;
    if (max_pending != 0)
        max_pending = std::max<unsigned long>(max_pending, solve_threads);

    std::mutex mtx;
    std::condition_variable cv;
    std::deque<Job*> netQ;    // jobs whose next stage is Request
    std::deque<Job*> solveQ;  // jobs whose next stage is Solve
    struct LiveJob {
        std::unique_ptr<Job> job;
        bool presolve; // counts toward `before_solve` until the job solves or fails pre-solve
    };
    std::unordered_map<Job*, LiveJob> live; // owns in-flight jobs
    unsigned long launched = 0;
    unsigned long completed = 0;
    unsigned long before_solve = 0; // admitted jobs that have not yet finished their solve step

    // --- helpers that must be called with `mtx` held ---------------------------------------

    auto finish = [&](Job* p) {
        m.attempted++;
        if (p->success)
            m.succeeded++;
        else
            m.failed++;
        m.request_elapsed_sum += p->network_seconds;
        if (!p->success && opts.verbose && !p->error.empty())
            std::cerr << std::format("[{} #{}] {}", opts.label, m.attempted, p->error) << std::endl;
        auto it = live.find(p);
        if (it != live.end()) {
            if (it->second.presolve && before_solve > 0) // failed before (or at) its solve step
                before_solve--;
            live.erase(it);
        }
        completed++;
    };

    auto topUp = [&]() {
        while (launched < count && live.size() < window &&
               (max_pending == 0 || before_solve < max_pending)) {
            std::unique_ptr<Job> job = factory();
            Job* p = job.get();
            live.emplace(p, LiveJob{std::move(job), true});
            netQ.push_back(p);
            launched++;
            before_solve++;
        }
    };

    // Route a job after it advanced a stage (called with `mtx` held).
    auto route = [&](Job* p) {
        switch (p->stage()) {
            case Stage::Request: netQ.push_back(p); break;
            case Stage::Solve:   solveQ.push_back(p); break;
            case Stage::Done:    finish(p); topUp(); break;
        }
    };

    // --- network driver: one thread, many concurrent connections via MultiPerform -----------

    auto networkDriver = [&]() {
        for (;;) {
            std::vector<Job*> group;
            {
                std::unique_lock<std::mutex> lk(mtx);
                cv.wait(lk, [&] { return !netQ.empty() || completed == count; });
                if (netQ.empty() && completed == count)
                    break;
                while (!netQ.empty() && group.size() < concurrency) {
                    group.push_back(netQ.front());
                    netQ.pop_front();
                }
            }
            if (group.empty())
                continue;

            cpr::MultiPerform multi;
            for (Job* p : group)
                multi.AddSession(p->session, p->prepareRequest());

            const auto t0 = clock::now();
            std::vector<cpr::Response> responses = multi.Perform();
            const double busy = secondsSince(t0);

            // Parse/route off-lock: every job in `group` is owned solely by this thread right
            // now (it is in no queue and no solver touches it), so this never races. Only the
            // queue hand-off and metric/bookkeeping updates below need the lock.
            enum class Next { Net, Solve, Fin };
            std::vector<std::pair<Job*, Next>> routed;
            routed.reserve(group.size());
            unsigned long long bytes_challenge = 0;
            unsigned long long bytes_protected = 0;
            for (size_t i = 0; i < group.size(); i++) {
                Job* p = group[i];
                // Account the bytes just sent before handleResponse() advances the job's step (so
                // trafficClass() still reflects the request that was performed).
                const uint64_t sent = requestBytesSent(*p->session);
                if (p->trafficClass() == Traffic::Protected)
                    bytes_protected += sent;
                else
                    bytes_challenge += sent;
                try {
                    if (i >= responses.size())
                        throw std::runtime_error("network driver returned fewer responses than requests");
                    p->network_seconds += responses[i].elapsed;
                    p->handleResponse(responses[i]);
                    switch (p->stage()) {
                        case Stage::Request: routed.emplace_back(p, Next::Net); break;
                        case Stage::Solve:   routed.emplace_back(p, Next::Solve); break;
                        case Stage::Done:    routed.emplace_back(p, Next::Fin); break;
                    }
                } catch (const std::exception& err) {
                    p->success = false;
                    p->error = err.what();
                    routed.emplace_back(p, Next::Fin); // errored jobs finish regardless of stage()
                }
            }

            {
                std::lock_guard<std::mutex> lk(mtx);
                m.net_busy_seconds += busy;
                m.requests += group.size();
                m.bytes_challenge += bytes_challenge;
                m.bytes_protected += bytes_protected;
                for (auto& [p, next] : routed) {
                    switch (next) {
                        case Next::Net:   netQ.push_back(p); break;
                        case Next::Solve: solveQ.push_back(p); break;
                        case Next::Fin:   finish(p); break;
                    }
                }
                topUp();
            }
            cv.notify_all();
        }
    };

    // --- solver stage: one thread for the GPU, a pool for the CPU ---------------------------

    auto solver = [&]() {
        for (;;) {
            Job* p = nullptr;
            {
                std::unique_lock<std::mutex> lk(mtx);
                cv.wait(lk, [&] { return !solveQ.empty() || completed == count; });
                if (solveQ.empty() && completed == count)
                    break;
                if (solveQ.empty())
                    continue;
                p = solveQ.front();
                solveQ.pop_front();
            }

            const auto t0 = clock::now();
            bool failed = false;
            std::string err;
            try {
                p->solve(opts.gpu);
            } catch (const std::exception& e) {
                failed = true;
                err = e.what();
            }
            const double busy = secondsSince(t0);

            {
                std::lock_guard<std::mutex> lk(mtx);
                m.solves++;
                m.solve_seconds += busy;
                m.hashes += p->solve_hashes;
                if (failed) {
                    p->success = false;
                    p->error = err;
                    finish(p);
                    topUp();
                } else {
                    // Solve done: this job no longer counts against the prefetch cap, which lets
                    // topUp admit a replacement as the solver drains.
                    auto it = live.find(p);
                    if (it != live.end() && it->second.presolve) {
                        it->second.presolve = false;
                        if (before_solve > 0)
                            before_solve--;
                    }
                    route(p);
                    topUp();
                }
            }
            cv.notify_all();
        }
    };

    {
        std::lock_guard<std::mutex> lk(mtx);
        topUp();
    }

    const auto wall0 = clock::now();
    std::thread net_thread(networkDriver);
    std::vector<std::thread> solve_pool;
    solve_pool.reserve(solve_threads);
    for (unsigned s = 0; s < solve_threads; s++)
        solve_pool.emplace_back(solver);

    net_thread.join();
    for (auto& t : solve_pool)
        t.join();
    m.wall_seconds = secondsSince(wall0);

    return m;
}

void Metrics::print(std::ostream& os) const {
    const double throughput = wall_seconds > 0 ? static_cast<double>(succeeded) / wall_seconds : 0.0;
    const double avg_latency_ms = requests > 0 ? (request_elapsed_sum / requests) * 1000.0 : 0.0;
    const double avg_solve_ms = solves > 0 ? (solve_seconds / solves) * 1000.0 : 0.0;
    const double solver_util = wall_seconds > 0 ? solve_seconds / (wall_seconds * solve_threads) : 0.0;
    const double net_util = wall_seconds > 0 ? net_busy_seconds / wall_seconds : 0.0;

    // Hash rate per solver-busy-second: for the GPU (one solver thread) this is the effective
    // device hash rate; for the CPU pool it is the per-thread rate. Based on the winning nonce,
    // so it is approximate (a lower bound) for the parallel GPU search.
    const double hashrate = solve_seconds > 0 ? static_cast<double>(hashes) / solve_seconds : 0.0;
    auto humanRate = [](double r) {
        if (r >= 1e9) return std::format("{:.2f} GH/s", r / 1e9);
        if (r >= 1e6) return std::format("{:.2f} MH/s", r / 1e6);
        if (r >= 1e3) return std::format("{:.2f} kH/s", r / 1e3);
        return std::format("{:.0f} H/s", r);
    };

    os << "\n==================== results ====================\n";
    os << std::format("accesses      : {} ok, {} failed, {} total\n", succeeded, failed, attempted);
    os << std::format("wall time     : {:.3f} s\n", wall_seconds);
    os << std::format("throughput    : {:.1f} successful accesses/s\n", throughput);
    os << std::format("network       : {} requests, avg latency {:.1f} ms, driver busy {:.1f}% of wall\n",
                      requests, avg_latency_ms, net_util * 100.0);
    os << std::format("bytes sent    : {} total (challenge {}, protected resource {})\n",
                      humanBytes(bytes_challenge + bytes_protected),
                      humanBytes(bytes_challenge), humanBytes(bytes_protected));
    os << std::format("solver        : {} solves, avg {:.1f} ms, {} thread(s), utilisation {:.1f}%\n",
                      solves, avg_solve_ms, solve_threads, solver_util * 100.0);
    os << std::format("hash rate     : ~{} per solver-second ({} hashes examined, approx = winning nonce)\n",
                      humanRate(hashrate), hashes);

    // Rough verdict to help spot the bottleneck while sweeping --jobs / difficulty.
    os << "bottleneck    : ";
    if (solver_util >= 0.90)
        os << "SOLVER saturated (compute-bound) — raise difficulty or it's as fast as the solver goes\n";
    else if (net_util >= 0.90)
        os << "NETWORK driver saturated (I/O-bound) — raise --jobs for more concurrency\n";
    else
        os << std::format("neither saturated (solver {:.0f}%, network {:.0f}%) — raise --jobs; "
                          "the barrier within MultiPerform waves may be the limit (see Option 2)\n",
                          solver_util * 100.0, net_util * 100.0);
    os << "=================================================\n";
}

} // namespace batch
