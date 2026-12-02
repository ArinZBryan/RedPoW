#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <array>
#include <memory>
#include <cpr/cpr.h>
#include <vendor/simdjson/simdjson.h>
#include <lexbor/dom/dom.h>

#include <batch.h>
#include <work_anubis.h>

namespace anubis {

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
    uint64_t nonce_max = 0;
    uint32_t difficulty_bits = 0;

    // Solve outputs, filled by solve().
    AnubisResult solve_result{};
    int64_t solve_ms = 0;

    // Submit output.
    cpr::Cookies pass_cookies;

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
};

// Factory for the batch engine.
std::unique_ptr<batch::Job> makeJob(const std::string& protected_url);

}
