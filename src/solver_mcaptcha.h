#pragma once
#include <string>
#include <exception>
#include <string_view>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <vector>
#include <utility>
#include <memory>

#include <cpr/cpr.h>
#include <lexbor/html/html.h>
#include <lexbor/dom/dom.h>
#include <lexbor/core/str.h>
#include <vendor/simdjson/simdjson.h>

#include <batch.h>
#include <work_mcaptcha.h>

namespace mcaptcha {

    struct ChallengeSpecification {
        std::u8string string;
        std::u8string salt;
        uint32_t difficulty_factor;
        uint64_t max_recorded_nonce;
    };

    struct PassResult {
        std::string token;
    };

    // Where the widget lives: the mCaptcha instance's origin and the sitekey, both taken
    // from the label's data-mcaptcha_url ("https://<instance>/widget/?sitekey=<key>")
    struct WidgetInfo {
        std::string instance_url;   // e.g. "https://mcaptcha.example.org", no trailing slash
        std::string sitekey;
    };

    // Target for the "config flood" mode: the PoW config endpoint and the JSON body to POST to it.
    struct ConfigTarget {
        std::string url;
        std::string body;
    };

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, ChallengeSpecification &out) noexcept;

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, PassResult &out) noexcept;

    // One mCaptchaSolver == one access == one batch::Job. Flow (5 network stages + a solve):
    //   GET page -> POST /pow/config -> SOLVE -> POST /pow/verify -> submit the form.
    class mCaptchaSolver : public batch::Job {
        std::string page_url;
        cpr::Header browser_header;
        simdjson::ondemand::parser parser;
        std::vector<char> parsebuf;
        struct ChallengeSpecification cs;

        // Pipeline progress: 0=GET page, 1=POST config, 2=solve, 3=POST verify, 4=submit form, 5=done.
        int step = 0;

        // State carried between phases.
        WidgetInfo widget;
        std::string config_url;
        std::string verify_url;
        std::string challenge_string;
        std::vector<std::pair<std::string, std::string>> fields;
        std::string action;
        std::string form_method;   // "get" or "post"
        std::string form_body;     // built once the token is known
        mCaptchaResult solve_result{};
        int64_t solve_ms = 0;
        std::string result_string;
        cpr::Response final_response;

        // Helpers (shared by the batch and single-run paths).
        std::string uint128_to_string(__uint128_t n);
        std::string resolveURL(const std::string& base, const std::string& ref);
        WidgetInfo parseWidgetURL(const std::string& widget_url);
        std::string form_urlencode(const std::string &str);

        void ingestPage(cpr::Response& resp);
        void ingestConfig(cpr::Response& resp);
        void ingestVerify(cpr::Response& resp);
        void ingestSubmit(cpr::Response& resp);

    public:

        class JSONException  : public std::runtime_error { using std::runtime_error::runtime_error; };
        class HTTPException  : public std::runtime_error { using std::runtime_error::runtime_error; };
        class ParseException : public std::runtime_error { using std::runtime_error::runtime_error; };

        mCaptchaSolver(std::string page_url);

        // batch::Job interface
        batch::Stage stage() const override;
        cpr::MultiPerform::HttpMethod prepareRequest() override;
        void handleResponse(cpr::Response& resp) override;
        void solve(bool gpu) override;
        batch::Traffic trafficClass() const override;

        // Single-run convenience path: run the whole flow synchronously, return the final response.
        cpr::Response submitProtectedForm(bool gpu);

        // Fetch the form page once and return the PoW config endpoint + request body, without
        // requesting a challenge or solving anything. Used to set up the config-flood mode.
        ConfigTarget fetchConfigTarget();
    };

    // Factory for the batch engine.
    std::unique_ptr<batch::Job> makeJob(const std::string& page_url);

    // Factory for a batch::Job that only POSTs to the mCaptcha config endpoint (no solve, no
    // verify) — used to hit the endpoint as fast as possible.
    std::unique_ptr<batch::Job> makeConfigFloodJob(const ConfigTarget& target);
}
