#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <array>
#include <memory>
#include <atomic>
#include <cpr/cpr.h>
#include <vendor/simdjson/simdjson.h>
#include <lexbor/dom/dom.h>

#include <batch.h>
#include <work_anubis.h>

namespace anubis {

// The browser User-Agent the solver sends by default (what --ua-default selects for the bypass test).
inline constexpr const char* kBrowserUserAgent =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";

enum class Algorithm { unset = 0, fast, slow, sha256, argon2id, hashx, metarefresh, preact };
struct Rules { Algorithm algorithm{}; uint32_t difficulty{}; };
struct Metadata { std::string Referer; std::string User_Agent; std::string X_Real_IP;};
struct Challenge {
    std::string issuedAt;
    Metadata metadata;
    std::string id;
    std::string method;
    std::string randomData;
    std::string policyRuleHash;
    uint32_t difficulty{};
    bool spent{};
    std::vector<std::string> extensions;
};
struct ChallengeSpec { Rules rules; Challenge challenge; };

// One AnubisSolver == one access == one batch::Job. It owns its own session (cookie jar),
// parser and challenge state, so any number of them can run concurrently.
class AnubisSolver : public batch::Job {
    std::string protected_url;
    simdjson::ondemand::parser parser;
    std::vector<char> parsebuf;
    ChallengeSpec challenge_specification;

    // Pipeline progress: 0=fetch challenge, 1=solve, 2=submit, 3=done.
    int step = 0;

    // When true (single-run convenience path), css-load @import subresources are fetched
    // synchronously to mimic a browser. The batch engine leaves this false so handleResponse
    // never blocks the network driver on extra requests.
    bool replay_subresources = false;

    // Solve inputs, filled by ingestChallenge().
    std::string base_prefix;
    std::string public_url;
    bool is_wasm = false;              // sha256 scheme vs. fast/slow
    std::vector<uint8_t> seed_bytes;
    uint32_t difficulty_bits = 0;

    // Solve outputs, filled by solve().
    AnubisResult solve_result{};
    int64_t solve_ms = 0;

    // Submit output.
    cpr::Cookies pass_cookies;

    // argon2id flood setup state (filled by probeChallenge()).
    cpr::Cookies probe_cookies;   // verification cookie(s) from the challenge page, replayed on forged submissions
    std::string redir_cached;     // precomputed redirect target so buildFakePassURL() cannot throw

    simdjson::ondemand::document scriptElementToJsonDocument(lxb_dom_node_t* e);
    std::string getStringFromTextNode(lxb_dom_node_t* text_node);
    void parseChallengeSpecFromTextNode(lxb_dom_node_t* text_node);
    std::vector<std::string> extractStyleImportURLs(lxb_dom_node_t *style_node);
    std::string chooseRedirect(std::string_view current_url, std::string_view public_url);
    std::string resolveURL(std::string_view base, std::string_view ref);
    std::string makePassURL(std::string_view base_prefix, std::string_view id, std::string_view hash_hex_string, std::string_view nonce_decimal_string, std::string_view redirect_URL, std::string_view elapsed_ms_decimal_string);
    std::string hashToHexString(const std::array<uint8_t, 32>& hash);
    std::vector<uint8_t> hexToBytes(std::string_view hex);

    // Phase implementations, shared by the batch engine and the single-run path.
    void ingestChallenge(cpr::Response& response);
    void ingestSubmit(cpr::Response& response);

public:
    class JSONException  : public std::runtime_error { using std::runtime_error::runtime_error; };
    class HTTPException  : public std::runtime_error { using std::runtime_error::runtime_error; };
    class ParseException : public std::runtime_error { using std::runtime_error::runtime_error; };

    AnubisSolver(std::string protected_url);

    // batch::Job interface
    batch::Stage stage() const override;
    cpr::MultiPerform::HttpMethod prepareRequest() override;
    void handleResponse(cpr::Response& resp) override;
    void solve(bool gpu) override;

    // Single-run convenience path: run the whole flow synchronously and return the pass cookies.
    cpr::Cookies accessProtectedResource(bool gpu);

    // --- argon2id flood attack ---
    // GET the protected page once (with the browser User-Agent) and classify it:
    //   Algorithm::unset  -> not a challenge (the request was let through / redirected)
    //   otherwise          -> the challenge's algorithm; the fields needed to forge pass-challenge
    //                         URLs and the verification cookie are retained for buildFakePassURL().
    // Throws HTTPException on a transport error.
    Algorithm probeChallenge();

    // Verification cookie(s) set by the last probeChallenge(), to replay on forged submissions.
    cpr::Cookies challengeCookies() const;

    // Build a pass-challenge URL for an (untested) nonce with a bogus response hash — same URL
    // format as the WASM submit. Precondition: probeChallenge() returned a real challenge.
    std::string buildFakePassURL(uint64_t nonce);
};

// Factory for the batch engine.
std::unique_ptr<batch::Job> makeJob(const std::string& protected_url);

// Factory for the user-agent bypass attack: a batch::Job that GETs the protected URL once with the
// given User-Agent (empty => no User-Agent header) and classifies the response. A request is "let
// through" (job success) when the response is NOT an Anubis challenge page; when it IS a challenge,
// `challenged` is incremented and the job is marked unsuccessful (so it does not rely on the bypass
// actually happening). Transport/HTTP errors also mark the job unsuccessful but do not touch
// `challenged`, so: challenged = *challenged, errors = failed - *challenged, let_through = succeeded.
std::unique_ptr<batch::Job> makeUaBypassJob(const std::string& protected_url,
                                            const std::string& user_agent,
                                            std::shared_ptr<std::atomic<uint64_t>> challenged);

// Human-readable name of an Anubis challenge algorithm (for diagnostics).
const char* algorithmName(Algorithm algorithm);

// Factory for the argon2id flood: a batch::Job that GETs one forged pass-challenge URL (carrying the
// verification cookie) and counts it as sent regardless of the server's (expected) rejection.
std::unique_ptr<batch::Job> makeArgonFloodJob(const std::string& pass_url, const cpr::Cookies& cookies);

}
