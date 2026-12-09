#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

using namespace std;
namespace fs = filesystem;

bool valid_name(const string& name) {
    if (name.empty() || name.size() > 64) return false;
    return all_of(name.begin(), name.end(), [](unsigned char ch) {
        return isalnum(ch) || ch == '-' || ch == '_';
    });
}

void usage() {
    cout << "Bounty Trail: a local research journal\n"
              << "Usage: bounty-trail init <program-name>\n"
              << "Names can use letters, numbers, hyphens, and underscores.\n";
}

int main(int argc, char* argv[]) {
    if (argc == 2 && string(argv[1]) == "--help") {
        usage();
        return 0;
    }
    if (argc != 3 || string(argv[1]) != "init") {
        usage();
        return 1;
    }

    const string name = argv[2];
    if (!valid_name(name)) {
        cerr << "Use a short program name without spaces or slashes.\n";
        return 1;
    }

    try {
        fs::create_directories(".data");
        const fs::path journal = fs::path(".data") / (name + ".md");
        if (fs::exists(journal)) {
            cerr << "Journal already exists: " << journal << '\n';
            return 1;
        }
        ofstream output(journal);
        if (!output) {
            cerr << "Could not create journal.\n";
            return 1;
        }
        output << "# " << name << "\n\n"
               << "## Scope and rules\n\n"
               << "## Observations\n\n"
               << "## Questions\n\n"
               << "## Tests\n\n"
               << "## Results\n";
        if (!output) {
            cerr << "Could not finish writing journal.\n";
            return 1;
        }
        cout << "Started " << journal << '\n';
    } catch (const fs::filesystem_error& error) {
        cerr << "File error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
