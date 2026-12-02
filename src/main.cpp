#include <vendor/argparse/argparse.hpp>

#include <iostream>
#include <string>
#include <format>
#include <thread>
#include <algorithm>
#include <functional>
#include <exception>

#include <batch.h>
#include <solver_mcaptcha.h>
#include <solver_anubis.h>

namespace {

// Options shared by every attack subcommand.
void addCommonArguments(argparse::ArgumentParser& cmd) {
    cmd.add_argument("-a", "--accelerated")
        .help("Use the GPU to solve the proof-of-work")
        .flag();
    cmd.add_argument("-n", "--count")
        .help("Number of times to access the protected resource (1 = single detailed run)")
        .scan<'i', int>()
        .default_value(1);
    cmd.add_argument("-j", "--jobs")
        .help("Max simultaneous network requests (one driver thread issues them together via "
              "the libcurl multi interface). 0 = auto. Sweep this to find where the network, "
              "rather than the solver, becomes the bottleneck.")
        .scan<'i', int>()
        .default_value(0);
    cmd.add_argument("--cpu-threads")
        .help("Number of CPU solver threads (ignored with --accelerated; the GPU uses one "
              "dedicated consumer thread). Default = hardware threads.")
        .scan<'i', int>()
        .default_value(0);
    cmd.add_argument("--window")
        .help("Max accesses kept in flight at once (bounds memory/sockets for large --count). "
              "0 = auto.")
        .scan<'i', int>()
        .default_value(0);
    cmd.add_argument("--max-pending")
        .help("Back-pressure: cap on challenges prefetched ahead of the solver (0 = unlimited). "
              "Server challenges expire, so when the solver is the bottleneck a small value (e.g. "
              "2-4) stops prefetched challenges aging out; leave 0 when network-bound.")
        .scan<'i', int>()
        .default_value(0);
}

// Build engine options from the parsed subcommand.
batch::Options makeOptions(argparse::ArgumentParser& cmd, const std::string& label) {
    batch::Options opts;
    opts.label = label;
    opts.count = static_cast<unsigned long>(cmd.get<int>("--count"));
    opts.gpu = cmd.get<bool>("--accelerated");
    opts.verbose = true;

    int jobs = cmd.get<int>("--jobs");
    opts.concurrency = jobs > 0 ? static_cast<unsigned>(jobs)
                                : static_cast<unsigned>(std::min<unsigned long>(opts.count, 64));

    int cpu = cmd.get<int>("--cpu-threads");
    if (cpu > 0) {
        opts.cpu_threads = static_cast<unsigned>(cpu);
    } else {
        unsigned hw = std::thread::hardware_concurrency();
        opts.cpu_threads = hw ? hw : 4;
    }

    int window = cmd.get<int>("--window");
    opts.window = window > 0 ? static_cast<unsigned long>(window) : 0;

    int max_pending = cmd.get<int>("--max-pending");
    opts.max_pending_solves = max_pending > 0 ? static_cast<unsigned long>(max_pending) : 0;
    return opts;
}

int runSubcommand(argparse::ArgumentParser& cmd, const std::string& label,
                  const std::function<std::unique_ptr<batch::Job>()>& factory,
                  const std::function<void(bool /*gpu*/)>& singleRun) {
    int count = cmd.get<int>("--count");
    if (count < 1) {
        std::cerr << "--count must be at least 1" << std::endl;
        return 1;
    }
    bool gpu = cmd.get<bool>("--accelerated");

    if (count == 1) {
        try {
            singleRun(gpu);
        } catch (const std::exception& err) {
            std::cerr << "Error: " << err.what() << std::endl;
            return 1;
        }
        return 0;
    }

    batch::Options opts = makeOptions(cmd, label);
    std::cout << std::format("Running {} {} access(es): up to {} concurrent request(s), {} solver{}.",
                             opts.count, label, opts.concurrency,
                             opts.gpu ? 1 : opts.cpu_threads, opts.gpu ? " (GPU)" : " CPU thread(s)")
              << std::endl;
    batch::Metrics metrics = batch::run(opts, factory);
    metrics.print(std::cout);
    return metrics.failed == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv){
    argparse::ArgumentParser program("RedPoW", "0.0.1");

    argparse::ArgumentParser anubis_command("anubis");
    anubis_command.add_description("Attack an anubis-protected web server");
    anubis_command.add_argument("url")
        .help("The URL of the webserver to attack");
    addCommonArguments(anubis_command);

    argparse::ArgumentParser mCaptcha_command("mcaptcha");
    mCaptcha_command.add_description("Attack an  mCaptcha-protected HTML form");
    mCaptcha_command.add_argument("url")
        .help("The URL of the website the form is located on");
    addCommonArguments(mCaptcha_command);

    program.add_subparser(anubis_command);
    program.add_subparser(mCaptcha_command);

    try {
        program.parse_args(argc, argv);
    } catch (const std::exception& err) {
        std::cerr << err.what() << std::endl;
        std::cerr << program;
        return 1;
    }

    if (program.is_subcommand_used("anubis")) {
        std::string url = anubis_command.get<std::string>("url");
        return runSubcommand(
            anubis_command, "anubis",
            [url] { return anubis::makeJob(url); },
            [&url](bool gpu) {
                anubis::AnubisSolver solver(url);
                cpr::Cookies cookies = solver.accessProtectedResource(gpu);
                std::cout << "Challenge passed. Cookies:" << std::endl;
                for (const auto& c : cookies)
                    std::cout << "  " << c.GetName() << "=" << c.GetValue() << std::endl;
            });
    } else if (program.is_subcommand_used("mcaptcha")) {
        std::string url = mCaptcha_command.get<std::string>("url");
        return runSubcommand(
            mCaptcha_command, "mcaptcha",
            [url] { return mcaptcha::makeJob(url); },
            [&url](bool gpu) {
                mcaptcha::mCaptchaSolver solver(url);
                cpr::Response res = solver.submitProtectedForm(gpu);
                std::cout << "Form submitted to " << res.url.str() << " (HTTP " << res.status_code << ")" << std::endl;
            });
    } else {
        std::cerr << "You must specify the type of service to attack" << std::endl;
    }

    return 0;
}
