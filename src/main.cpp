#include <vendor/argparse/argparse.hpp>

#include <iostream>
#include <string>
#include <format>
#include <solver_mcaptcha.h>
#include <solver_anubis.h>

int main(int argc, char** argv){
    argparse::ArgumentParser program("RedPoW", "0.0.1");
    
    argparse::ArgumentParser anubis_command("anubis");
    anubis_command.add_description("Attack an anubis-protected web server");
    anubis_command.add_argument("url")
        .help("The URL of the webserver to attack");
    anubis_command.add_argument("-a", "--accelerated")
        .help("Use the GPU")
        .flag();

    argparse::ArgumentParser mCaptcha_command("mcaptcha");
    mCaptcha_command.add_description("Attack an  mCaptcha-protected HTML form");
    mCaptcha_command.add_argument("url")
        .help("The URL of the website the form is located on");
    mCaptcha_command.add_argument("-a", "--accelerated")
        .help("Use the GPU")
        .flag();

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
        std::string url =  anubis_command.get<std::string>("url");
        try {
            anubis::AnubisSolver anubisSolver(url);
            cpr::Cookies cookies = anubisSolver.accessProtectedResource(anubis_command.get<bool>("--accelerated"));
            std::cout << "Challenge passed. Cookies:" << std::endl;
            for (const auto& c : cookies) {
                std::cout << "  " << c.GetName() << "=" << c.GetValue() << std::endl;
            }
        } catch (const std::exception& err) {
            std::cerr << "Error: " << err.what() << std::endl;
            return 1;
        }
    } else if (program.is_subcommand_used("mcaptcha")) {
        std::string url = mCaptcha_command.get<std::string>("url");
        try {
            mcaptcha::mCaptchaSolver mcaptchaSolver(url);
            cpr::Response res = mcaptchaSolver.submitProtectedForm(mCaptcha_command.get<bool>("--accelerated"));
            std::cout << "Form submitted to " << res.url.str() << " (HTTP " << res.status_code << ")" << std::endl;
        } catch (const std::exception& err) {
            std::cerr << "Error: " << err.what() << std::endl;
            return 1;
        }
    } else {
        std::cerr << "You must specify the type of service to attack" << std::endl;
    }

    return 0;
}
