#include <iostream>
#include <fstream>
#include <filesystem>
#include <string>
#include <array>
#include <vector>
#include <algorithm>
#include <cctype>

struct Findings
{
    std::filesystem::path filePath;
    std::size_t lineNumber{};
    std::string detectionType{};
    std::string severity{};
};

int main(int argc, char *argv[])
{
    std::vector<Findings> findingVector;
    std::array<std::string_view, 5> wordArray = {"password", "api_key", "secret", "token", "private_key"};
    std::array<std::string_view, 8> extensionArrays = {".txt", ".env", ".ini", ".conf", ".json", ".yml", ".log", ".md"};
    std::array<std::string_view, 4> badExtensionArrays = {".pdf.exe", ".docx.exe", ".jpg.exe", ".png.exe"};

    if (argc == 2)
    {
        if (!std::filesystem::exists(argv[1]))
        {
            std::cerr << "The path specified doesnt exists.\n";
            return 1;
        }
        else if (!std::filesystem::is_directory(argv[1]))
        {
            std::cerr << "The path specified point to a file, you need to specify a path to a folder!\n";
            return 1;
        }

        try
        {
            for (const auto &file : std::filesystem::recursive_directory_iterator(argv[1], std::filesystem::directory_options::skip_permission_denied))
            {
                if (!file.is_regular_file())
                    continue;

                // handle UTF-8 encoded name
                auto u8ext = file.path().extension().u8string();
                auto u8name = file.path().filename().u8string();

                std::string ext(u8ext.begin(), u8ext.end());
                std::string name(u8name.begin(), u8name.end());

                std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c)
                               { return static_cast<char>(std::tolower(c)); });
                std::transform(name.begin(), name.end(), name.begin(), [](unsigned char ch)
                               { return static_cast<char>(std::tolower(ch)); });

                if (std::any_of(extensionArrays.begin(), extensionArrays.end(), [&ext](std::string_view e)
                                { return e == ext; }))
                {
                    std::ifstream fichier(file.path());

                    if (!fichier.is_open())
                    {
                        std::cerr << "Error, could not open the file.\n";
                        continue;
                    }

                    std::string line{};
                    std::size_t lineCount{};
                    while (std::getline(fichier, line))
                    {
                        lineCount++;
                        std::transform(line.begin(), line.end(), line.begin(), [](unsigned char cha)
                                       { return static_cast<char>(std::tolower(cha)); });

                        for (std::string_view words : wordArray)
                        {
                            if (line.find(words) != std::string::npos)
                            {
                                findingVector.push_back(Findings(file.path(), lineCount, "Vulnerable Password", "High"));
                                break;
                            }
                        }
                    }
                }
                else if (std::any_of(badExtensionArrays.begin(), badExtensionArrays.end(), [&name](std::string_view e)
                                     { return name.ends_with(e); }))
                {
                    findingVector.push_back(Findings(file.path(), 0, "Malicious Extension", "Critical"));
                }
            }
        }

        catch (const std::exception &error)
        {
            std::cerr << "Error: " << error.what() << std::endl;
            return 1;
        }

        catch (...)
        {
            std::cerr << "Unknown Exception." << std::endl;
            return 1;
        }
    }

    else
    {
        std::cerr << "No argument/more than 2 arguments were given, you need to execute the program with the path you want to explore! \n";
        return 1;
    }

    if (!findingVector.empty())
    {
        std::cout << "We found " << findingVector.size() << " problem(s) during the scan.\n";
        for (const auto &ele : findingVector)
        {
            std::cout << "This problem concerns: " << ele.detectionType << '\n';
            std::cout << "It is of " << ele.severity << " risk\n";
            std::cout << "It got detected in: " << ele.filePath << '\n';
            std::cout << "At the line: " << ele.lineNumber << '\n';
        }
    }
    else
    {
        std::cout << "Nothing was found during the scan!" << std::endl;
        return 0;
    }

    return 0;
}
