#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

bool valid_name(const std::string& name) {
    if (name.empty() || name.size() > 64) return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '-' || ch == '_';
    });
}

void usage() {
    std::cout << "Bounty Trail: a local research journal\n"
              << "Usage: bounty-trail init <program-name>\n"
              << "Names can use letters, numbers, hyphens, and underscores.\n";
}

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string(argv[1]) == "--help") {
        usage();
        return 0;
    }
    if (argc != 3 || std::string(argv[1]) != "init") {
        usage();
        return 1;
    }

    const std::string name = argv[2];
    if (!valid_name(name)) {
        std::cerr << "Use a short program name without spaces or slashes.\n";
        return 1;
    }

    try {
        fs::create_directories(".data");
        const fs::path journal = fs::path(".data") / (name + ".md");
        if (fs::exists(journal)) {
            std::cerr << "Journal already exists: " << journal << '\n';
            return 1;
        }
        std::ofstream output(journal);
        if (!output) {
            std::cerr << "Could not create journal.\n";
            return 1;
        }
        output << "# " << name << "\n\n"
               << "## Scope and rules\n\n"
               << "## Observations\n\n"
               << "## Questions\n\n"
               << "## Tests\n\n"
               << "## Results\n";
        if (!output) {
            std::cerr << "Could not finish writing journal.\n";
            return 1;
        }
        std::cout << "Started " << journal << '\n';
    } catch (const fs::filesystem_error& error) {
        std::cerr << "File error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
