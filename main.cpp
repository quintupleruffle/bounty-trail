#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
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
              << "Usage:\n"
              << "  bounty-trail init <program-name>\n"
              << "  bounty-trail observe <program-name> <note>\n"
              << "Names can use letters, numbers, hyphens, and underscores.\n";
}

bool valid_note(const string& note) {
    if (note.empty() || note.size() > 500) return false;
    return none_of(note.begin(), note.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    });
}

int main(int argc, char* argv[]) {
    if (argc == 2 && string(argv[1]) == "--help") {
        usage();
        return 0;
    }
    if (argc < 3) {
        usage();
        return 1;
    }

    const string command = argv[1];
    const string name = argv[2];
    if (!valid_name(name)) {
        cerr << "Use a short program name without spaces or slashes.\n";
        return 1;
    }

    try {
        const fs::path journal = fs::path(".data") / (name + ".md");
        if (command == "init" && argc == 3) {
            fs::create_directories(".data");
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
        } else if (command == "observe" && argc == 4) {
            const string note = argv[3];
            if (!valid_note(note)) {
                cerr << "Note must be one line and at most 500 characters.\n";
                return 1;
            }
            ifstream input(journal);
            if (!input) {
                cerr << "Journal not found: " << journal << '\n';
                return 1;
            }
            string contents((istreambuf_iterator<char>(input)), istreambuf_iterator<char>());
            if (input.bad()) {
                cerr << "Could not read journal.\n";
                return 1;
            }
            const size_t section = contents.find("## Observations\n");
            const size_t next = section == string::npos
                ? string::npos : contents.find("\n## ", section + 16);
            if (next == string::npos) {
                cerr << "Journal is missing the observations section.\n";
                return 1;
            }
            contents.insert(next, "- " + note + "\n");
            const fs::path temporary = journal.string() + ".tmp";
            ofstream output(temporary, ios::trunc);
            output << contents;
            output.close();
            if (!output) {
                cerr << "Could not save observation.\n";
                return 1;
            }
            fs::rename(temporary, journal);
            cout << "Added observation to " << journal << '\n';
        } else {
            usage();
            return 1;
        }
    } catch (const fs::filesystem_error& error) {
        cerr << "File error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
