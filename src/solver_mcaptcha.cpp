#include <string>
#include <vector>
#include <format>
#include <string_view>
#include <chrono>
#include <span>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <algorithm>
#include <optional>
#include <cctype>
#include <memory>

#include <cpr/cpr.h>
#include <curl/curl.h>
#include <lexbor/html/html.h>
#include <lexbor/dom/dom.h>
#include <vendor/simdjson/simdjson.h>

#include <htmldocument.h>
#include <work_mcaptcha.h>
#include <solver_mcaptcha.h>

#ifndef THROW_JSON_PARSE_ERR
#define THROW_JSON_PARSE_ERR(result)                                     \
    if (!(result).has_value())                                           \
    {                                                                    \
        std::string msg(simdjson::error_message((result).error()));      \
        throw JSONException(std::format("Json Parsing Error: {}", msg)); \
    }
#endif

namespace mcaptcha
{

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, ChallengeSpecification &out) noexcept
    {
        simdjson::ondemand::object o;
        SIMDJSON_TRY(val.get_object().get(o));
        SIMDJSON_TRY(o["string"].get(out.string));
        SIMDJSON_TRY(o["salt"].get(out.salt));
        SIMDJSON_TRY(o["difficulty_factor"].get(out.difficulty_factor));
        SIMDJSON_TRY(o["max_recorded_nonce"].get(out.max_recorded_nonce));
        return simdjson::SUCCESS;
    }

    simdjson::error_code tag_invoke(simdjson::deserialize_tag, auto &val, PassResult &out) noexcept
    {
        simdjson::ondemand::object o;
        SIMDJSON_TRY(val.get_object().get(o));
        SIMDJSON_TRY(o["token"].get(out.token));
        return simdjson::SUCCESS;
    }

    mCaptchaSolver::mCaptchaSolver(std::string page_url) : page_url(std::move(page_url)),
                                                            browser_header{
                                                                {"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"},
                                                                {"Accept", "text/html,*/*"},
                                                                {"Accept-Encoding", "gzip"}}
    {
        session = std::make_shared<cpr::Session>();
        session->SetHeader(browser_header);
        // Lets curl decode the gzip bodies the header above asks for (on every request, not just the first)
        session->SetAcceptEncoding(cpr::AcceptEncoding{});
    }

    std::string mCaptchaSolver::uint128_to_string(__uint128_t n)
    {
        // The server compares `result` with score.to_string() exactly, so the digits must be in the right order
        if (n == 0) { return "0"; }
        std::string res;
        res.reserve(40);
        while (n > 0)
        {
            res.push_back(static_cast<char>('0' + static_cast<int>(n % 10)));
            n /= 10;
        }
        std::reverse(res.begin(), res.end());
        return res;
    }

    std::string mCaptchaSolver::form_urlencode(const std::string &str)
    {
        std::string encoded;
        encoded.reserve(str.size() * 3); // Worst-case allocation

        for (unsigned char c : str)
        {
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '*')
            {
                encoded.push_back(static_cast<char>(c));
            }
            else if (c == ' ')
            {
                encoded.push_back('+');
            }
            else
            {
                char buf[4];
                std::snprintf(buf, sizeof(buf), "%%%02X", c);
                encoded.append(buf, 3);
            }
        }
        return encoded;
    }

    namespace
    {
        // RAII wrapper for libcurl's URL API (RFC 3986 parsing and relative resolution)
        struct CurlUrl
        {
            CURLU *h = curl_url();
            CurlUrl() = default;
            ~CurlUrl() { curl_url_cleanup(h); }
            CurlUrl(const CurlUrl &) = delete;
            CurlUrl &operator=(const CurlUrl &) = delete;

            bool set(CURLUPart part, const char *value, unsigned int flags = 0)
            {
                return curl_url_set(h, part, value, flags) == CURLUE_OK;
            }
            std::optional<std::string> get(CURLUPart part, unsigned int flags = 0) const
            {
                char *out = nullptr;
                if (curl_url_get(h, part, &out, flags) != CURLUE_OK || out == nullptr)
                    return std::nullopt;
                std::string s(out);
                curl_free(out);
                return s;
            }
        };

        std::optional<std::string> attribute(lxb_dom_element_t *el, std::string_view name)
        {
            size_t len = 0;
            const lxb_char_t *v = lxb_dom_element_get_attribute(el, reinterpret_cast<const lxb_char_t *>(name.data()), name.size(), &len);
            if (v == nullptr)
                return std::nullopt;
            return std::string(reinterpret_cast<const char *>(v), len);
        }

        std::string lowercase(std::string s)
        {
            for (char &c : s)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return s;
        }
    }

    // Resolve `ref` against `base` like a browser would ("" means the base itself)
    std::string mCaptchaSolver::resolveURL(const std::string &base, const std::string &ref)
    {
        CurlUrl u;
        if (!u.set(CURLUPART_URL, base.c_str()) || (!ref.empty() && !u.set(CURLUPART_URL, ref.c_str())))
            throw ParseException(std::format("Cannot resolve URL '{}' against '{}'", ref, base));
        u.set(CURLUPART_FRAGMENT, nullptr);
        return u.get(CURLUPART_URL).value_or(base);
    }

    WidgetInfo mCaptchaSolver::parseWidgetURL(const std::string &widget_url)
    {
        CurlUrl u;
        if (!u.set(CURLUPART_URL, widget_url.c_str()))
            throw ParseException(std::format("Malformed mCaptcha widget URL: {}", widget_url));

        // The widget calls the API relative to its own origin, so that origin is the instance
        WidgetInfo info;
        std::optional<std::string> query = u.get(CURLUPART_QUERY);
        if (query)
        {
            std::string_view rest = *query;
            while (!rest.empty())
            {
                size_t amp = rest.find('&');
                std::string_view pair = rest.substr(0, amp);
                rest = amp == std::string_view::npos ? std::string_view{} : rest.substr(amp + 1);
                if (pair.starts_with("sitekey="))
                {
                    std::string raw(pair.substr(8));
                    int out_len = 0;
                    char *decoded = curl_easy_unescape(nullptr, raw.c_str(), static_cast<int>(raw.size()), &out_len);
                    if (decoded != nullptr)
                    {
                        info.sitekey.assign(decoded, out_len);
                        curl_free(decoded);
                    }
                    break;
                }
            }
        }
        if (info.sitekey.empty())
            throw ParseException(std::format("mCaptcha widget URL has no sitekey: {}", widget_url));

        u.set(CURLUPART_PATH, "/");
        u.set(CURLUPART_QUERY, nullptr);
        u.set(CURLUPART_FRAGMENT, nullptr);
        info.instance_url = u.get(CURLUPART_URL).value_or("");
        while (info.instance_url.ends_with('/'))
            info.instance_url.pop_back();
        return info;
    }

    // --- phase: parse the form page, locate the widget, collect the other form fields ----------
    void mCaptchaSolver::ingestPage(cpr::Response &formPage)
    {
        if (formPage.error)
            throw HTTPException(std::format("GET {} failed: {}", page_url, formPage.error.message));
        if (formPage.status_code >= 400)
            throw HTTPException(std::format("GET {} returned HTTP {}", page_url, formPage.status_code));
        HTMLDocument doc(formPage);

        lxb_dom_collection_t *form_elements = doc.getElementsByTag("form", doc.body());
        lxb_dom_element_t *form_element = nullptr;
        std::optional<std::string> widget_url;
        for (size_t i = 0; i < lxb_dom_collection_length(form_elements); i++)
        {
            lxb_dom_element_t *candidate = lxb_dom_collection_element(form_elements, i);
            lxb_dom_node_t *label_node = doc.getElementById("mcaptcha__token-label", lxb_dom_interface_node(candidate));
            if (label_node == nullptr)
                continue;
            widget_url = attribute(lxb_dom_interface_element(label_node), "data-mcaptcha_url");
            if (!widget_url)
            {
                lxb_dom_collection_destroy(form_elements, true);
                throw ParseException("Malformed mCaptcha form: label has no data-mcaptcha_url");
            }
            form_element = candidate;
            break;
        }
        lxb_dom_collection_destroy(form_elements, true); // frees the list only; the elements belong to doc
        if (form_element == nullptr)
            throw ParseException("Site does not contain mCaptcha form");

        // The instance can be on a different host (and scheme/port) from the page with the form
        widget = parseWidgetURL(resolveURL(page_url, *widget_url));
        config_url = widget.instance_url + "/api/v1/pow/config";
        verify_url = widget.instance_url + "/api/v1/pow/verify";

        // Collect the form's other fields the way a browser would
        fields.clear();
        lxb_dom_node_t *form_node = lxb_dom_interface_node(form_element);
        lxb_dom_collection_t *inputs = doc.getElementsByTag("input", form_node);
        for (size_t i = 0; i < lxb_dom_collection_length(inputs); i++)
        {
            lxb_dom_element_t *in = lxb_dom_collection_element(inputs, i);
            std::string name = attribute(in, "name").value_or("");
            if (name.empty() || name == "mcaptcha__token" || lxb_dom_element_has_attribute(in, reinterpret_cast<const lxb_char_t *>("disabled"), 8))
                continue;
            std::string type = lowercase(attribute(in, "type").value_or("text"));
            if (type == "submit" || type == "button" || type == "image" || type == "reset" || type == "file")
                continue;
            if (type == "checkbox" || type == "radio")
            {
                if (!lxb_dom_element_has_attribute(in, reinterpret_cast<const lxb_char_t *>("checked"), 7))
                    continue;
                fields.emplace_back(name, attribute(in, "value").value_or("on"));
                continue;
            }
            fields.emplace_back(name, attribute(in, "value").value_or(""));
        }
        lxb_dom_collection_destroy(inputs, true);
        lxb_dom_collection_t *textareas = doc.getElementsByTag("textarea", form_node);
        for (size_t i = 0; i < lxb_dom_collection_length(textareas); i++)
        {
            lxb_dom_element_t *ta = lxb_dom_collection_element(textareas, i);
            std::string name = attribute(ta, "name").value_or("");
            if (name.empty())
                continue;
            size_t len = 0;
            lxb_char_t *text = lxb_dom_node_text_content(lxb_dom_interface_node(ta), &len);
            fields.emplace_back(name, text ? std::string(reinterpret_cast<const char *>(text), len) : std::string());
            if (text)
                lxb_dom_document_destroy_text(lxb_dom_interface_node(ta)->owner_document, text);
        }
        lxb_dom_collection_destroy(textareas, true);

        // A missing action means "this page"; a missing method means GET
        action = resolveURL(page_url, attribute(form_element, "action").value_or(""));
        form_method = lowercase(attribute(form_element, "method").value_or("get"));
    }

    // --- phase: parse the PoW config response into solve inputs --------------------------------
    void mCaptchaSolver::ingestConfig(cpr::Response &challengeResponse)
    {
        if (challengeResponse.error)
            throw HTTPException(std::format("POST {} failed: {}", config_url, challengeResponse.error.message));
        if (challengeResponse.status_code != 200)
            throw HTTPException(std::format("{} returned HTTP {}: {}", config_url, challengeResponse.status_code, challengeResponse.text));
        parsebuf.resize(challengeResponse.text.size() + simdjson::SIMDJSON_PADDING);
        std::memcpy(parsebuf.data(), challengeResponse.text.data(), challengeResponse.text.size());
        simdjson::ondemand::document challenge_spec_json_doc = parser.iterate(parsebuf.data(), challengeResponse.text.size(), parsebuf.size());
        if (auto err = challenge_spec_json_doc.get(cs))
        {
            throw JSONException(std::format("JSON parsing error: {}", simdjson::error_message(err)));
        }
        // The work functions hard-code bincode's 32-byte length prefix (and only assert() it)
        if (cs.string.size() != 32)
            throw ParseException(std::format("Unexpected challenge string length {} (expected 32)", cs.string.size()));
        challenge_string.assign(cs.string.begin(), cs.string.end());
    }

    // --- phase: parse the verify response into the pass token ----------------------------------
    void mCaptchaSolver::ingestVerify(cpr::Response &verifyResponse)
    {
        if (verifyResponse.error)
            throw HTTPException(std::format("POST {} failed: {}", verify_url, verifyResponse.error.message));
        // On failure the body is {"error": "..."}; surface it instead of a "no such field" JSON error.
        // Note the challenge string is now spent either way.
        if (verifyResponse.status_code != 200)
            throw HTTPException(std::format("{} returned HTTP {}: {}", verify_url, verifyResponse.status_code, verifyResponse.text));
        struct PassResult pr;
        parsebuf.resize(verifyResponse.text.size() + simdjson::SIMDJSON_PADDING);
        std::memcpy(parsebuf.data(), verifyResponse.text.data(), verifyResponse.text.size());
        simdjson::ondemand::document result_resp_doc = parser.iterate(parsebuf.data(), verifyResponse.text.size(), parsebuf.size());
        if (auto err = result_resp_doc.get(pr))
        {
            throw JSONException(std::format("JSON parsing error: {}", simdjson::error_message(err)));
        }

        // Token obtained: complete the form submission body
        fields.emplace_back("mcaptcha__token", pr.token);
        form_body.clear();
        for (const auto &[name, value] : fields)
        {
            if (!form_body.empty())
                form_body += '&';
            form_body += form_urlencode(name) + "=" + form_urlencode(value);
        }
    }

    void mCaptchaSolver::ingestSubmit(cpr::Response &submitResponse)
    {
        if (submitResponse.error)
            throw HTTPException(std::format("Form submission failed: {}", submitResponse.error.message));
        if (submitResponse.status_code >= 400)
            throw HTTPException(std::format("Form submission to {} returned HTTP {}: {}", submitResponse.url.str(), submitResponse.status_code, submitResponse.text.substr(0, 500)));
        final_response = submitResponse;
        success = true;
    }

    // --- batch::Job interface ------------------------------------------------------------------
    batch::Stage mCaptchaSolver::stage() const
    {
        if (step == 2)
            return batch::Stage::Solve;
        if (step >= 5)
            return batch::Stage::Done;
        return batch::Stage::Request;
    }

    cpr::MultiPerform::HttpMethod mCaptchaSolver::prepareRequest()
    {
        using HttpMethod = cpr::MultiPerform::HttpMethod;
        switch (step)
        {
        case 0: // GET the form page
            session->SetUrl(cpr::Url{page_url});
            session->SetHeader(browser_header); // drop any Content-Type from a previous request
            return HttpMethod::GET_REQUEST;
        case 1: // POST the PoW config request
            session->SetUrl(cpr::Url{config_url});
            session->SetBody(cpr::Body{std::format(R"({{"key":"{}"}})", widget.sitekey)});
            session->SetHeader(browser_header);
            session->UpdateHeader(cpr::Header{{"Content-Type", "application/json"}});
            return HttpMethod::POST_REQUEST;
        case 3: // POST the solved PoW to verify
        {
            result_string = uint128_to_string(solve_result.score);
            session->SetUrl(cpr::Url{verify_url});
            session->SetBody(cpr::Body{std::format(
                R"({{"key":"{}","string":"{}","nonce":{},"result":"{}","time":{},"worker_type":"wasm"}})",
                widget.sitekey, challenge_string, solve_result.nonce, result_string, solve_ms)});
            session->SetHeader(browser_header);
            session->UpdateHeader(cpr::Header{{"Content-Type", "application/json"}});
            return HttpMethod::POST_REQUEST;
        }
        default: // case 4: submit the form itself
            if (form_method == "post")
            {
                session->SetUrl(cpr::Url{action});
                session->SetBody(cpr::Body{form_body});
                session->SetHeader(browser_header);
                session->UpdateHeader(cpr::Header{{"Content-Type", "application/x-www-form-urlencoded"}});
                return HttpMethod::POST_REQUEST;
            }
            else
            {
                // GET replaces the action's query string with the form data
                CurlUrl u;
                u.set(CURLUPART_URL, action.c_str());
                u.set(CURLUPART_QUERY, form_body.c_str());
                session->SetUrl(cpr::Url{u.get(CURLUPART_URL).value_or(action)});
                session->SetHeader(browser_header);
                return HttpMethod::GET_REQUEST;
            }
        }
    }

    void mCaptchaSolver::handleResponse(cpr::Response &resp)
    {
        switch (step)
        {
        case 0: ingestPage(resp);   step = 1; break;
        case 1: ingestConfig(resp); step = 2; break;
        case 3: ingestVerify(resp); step = 4; break;
        default: ingestSubmit(resp); step = 5; break; // case 4
        }
    }

    batch::Traffic mCaptchaSolver::trafficClass() const
    {
        // step 0 = GET the form page, step 4 = submit the form: both hit the protected resource.
        // step 1 = POST /pow/config, step 3 = POST /pow/verify: the mCaptcha challenge round-trip.
        return (step == 0 || step == 4) ? batch::Traffic::Protected : batch::Traffic::Challenge;
    }

    void mCaptchaSolver::solve(bool gpu)
    {
        const auto t0 = std::chrono::high_resolution_clock::now();
        std::optional<mCaptchaResult> result;
        if (gpu)
            result = do_mCaptcha_gpu(cs.salt, cs.string, cs.difficulty_factor);
        else
            result = do_mCaptcha_singlethreaded_cpu(cs.salt, cs.string, cs.difficulty_factor);
        const auto t1 = std::chrono::high_resolution_clock::now();
        solve_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        if (!result.has_value())
            throw std::runtime_error("Unable to find a nonce that satisfies the difficulty requirements");
        solve_result = result.value();
        solve_hashes = solve_result.nonce; // ~hashes examined (exact for CPU, proxy for GPU)
        step = 3;
    }

    cpr::Response mCaptchaSolver::submitProtectedForm(bool gpu)
    {
        // Run the same phases synchronously.
        auto perform = [&](cpr::MultiPerform::HttpMethod method) {
            return method == cpr::MultiPerform::HttpMethod::POST_REQUEST ? session->Post() : session->Get();
        };

        cpr::Response r = perform(prepareRequest()); // GET page
        handleResponse(r);
        r = perform(prepareRequest());               // POST config
        handleResponse(r);

        solve(gpu);
        std::cout << std::format("Solved: nonce={} result={} in {} ms", solve_result.nonce, uint128_to_string(solve_result.score), solve_ms) << std::endl;

        r = perform(prepareRequest());               // POST verify
        handleResponse(r);
        r = perform(prepareRequest());               // submit form
        handleResponse(r);

        return final_response;
    }

    ConfigTarget mCaptchaSolver::fetchConfigTarget()
    {
        // One-shot: fetch the form page and parse out the widget, then stop. ingestPage() fills
        // `config_url` and `widget.sitekey`; we never request a challenge or solve.
        (void)prepareRequest();            // step 0 configures the GET of the form page
        cpr::Response page = session->Get();
        ingestPage(page);
        return ConfigTarget{config_url, std::format(R"({{"key":"{}"}})", widget.sitekey)};
    }

    namespace
    {
        // A batch::Job that performs a single POST to the mCaptcha config endpoint and nothing else.
        // No challenge is solved and no response is validated: it exists to hit the endpoint as fast
        // as the engine's concurrent network driver allows.
        class ConfigFloodJob : public batch::Job
        {
            std::string url;
            std::string body;
            int step = 0; // 0 = POST config, 1 = done

        public:
            ConfigFloodJob(std::string url, std::string body) : url(std::move(url)), body(std::move(body))
            {
                session = std::make_shared<cpr::Session>();
                session->SetHeader(cpr::Header{
                    {"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"},
                    {"Accept", "*/*"},
                    {"Accept-Encoding", "gzip"},
                    {"Content-Type", "application/json"}});
                session->SetAcceptEncoding(cpr::AcceptEncoding{});
            }

            batch::Stage stage() const override { return step == 0 ? batch::Stage::Request : batch::Stage::Done; }

            cpr::MultiPerform::HttpMethod prepareRequest() override
            {
                session->SetUrl(cpr::Url{url});
                session->SetBody(cpr::Body{body});
                return cpr::MultiPerform::HttpMethod::POST_REQUEST;
            }

            void handleResponse(cpr::Response &resp) override
            {
                // Any HTTP response counts as a completed hit — we measure how fast the endpoint can
                // be reached, not whether the challenge is usable (a 4xx such as "exists" is still the
                // server responding). Only a transport-level failure counts as a failure.
                if (resp.error)
                    throw std::runtime_error(std::format("POST {} failed: {}", url, resp.error.message));
                success = true;
                step = 1;
            }

            void solve(bool) override {} // never reached: the job has no Solve stage
        };
    }

    std::unique_ptr<batch::Job> makeJob(const std::string &page_url)
    {
        return std::make_unique<mCaptchaSolver>(page_url);
    }

    std::unique_ptr<batch::Job> makeConfigFloodJob(const ConfigTarget &target)
    {
        return std::make_unique<ConfigFloodJob>(target.url, target.body);
    }
}
