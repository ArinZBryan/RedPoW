#include <batch.h>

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

    std::mutex mtx;
    std::condition_variable cv;
    std::deque<Job*> netQ;    // jobs whose next stage is Request
    std::deque<Job*> solveQ;  // jobs whose next stage is Solve
    std::unordered_map<Job*, std::unique_ptr<Job>> live; // owns in-flight jobs
    unsigned long launched = 0;
    unsigned long completed = 0;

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
        live.erase(p);
        completed++;
    };

    auto topUp = [&]() {
        while (launched < count && live.size() < window) {
            std::unique_ptr<Job> job = factory();
            Job* p = job.get();
            live.emplace(p, std::move(job));
            netQ.push_back(p);
            launched++;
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
            for (size_t i = 0; i < group.size(); i++) {
                Job* p = group[i];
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
                if (failed) {
                    p->success = false;
                    p->error = err;
                    finish(p);
                    topUp();
                } else {
                    route(p);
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

    os << "\n==================== results ====================\n";
    os << std::format("accesses      : {} ok, {} failed, {} total\n", succeeded, failed, attempted);
    os << std::format("wall time     : {:.3f} s\n", wall_seconds);
    os << std::format("throughput    : {:.1f} successful accesses/s\n", throughput);
    os << std::format("network       : {} requests, avg latency {:.1f} ms, driver busy {:.1f}% of wall\n",
                      requests, avg_latency_ms, net_util * 100.0);
    os << std::format("solver        : {} solves, avg {:.1f} ms, {} thread(s), utilisation {:.1f}%\n",
                      solves, avg_solve_ms, solve_threads, solver_util * 100.0);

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
