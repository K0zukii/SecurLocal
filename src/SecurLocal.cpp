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
        try
        {
            for (const auto &file : std::filesystem::recursive_directory_iterator(argv[1], std::filesystem::directory_options::skip_permission_denied))
            {
                std::string ext = file.path().extension().string();
                std::string name = file.path().filename().string();
                std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
                std::transform(name.begin(), name.end(), name.begin(), ::tolower);

                if (file.is_regular_file() && std::any_of(extensionArrays.begin(), extensionArrays.end(), [&ext](std::string_view e)
                                                          { return e == ext; }))
                {
                    std::ifstream fichier(file.path());

                    if (!fichier.is_open())
                    {
                        std::cerr << "Error, could not open the file." << std::endl;
                        continue;
                    }

                    std::string line{};
                    std::size_t lineCount{};
                    while (std::getline(fichier, line))
                    {
                        lineCount++;
                        std::transform(line.begin(), line.end(), line.begin(), ::tolower);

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
                else if (file.is_regular_file() && std::any_of(badExtensionArrays.begin(), badExtensionArrays.end(), [&ext](std::string_view e)
                                                               { return e == ext; }))
                {
                    findingVector.push_back(Findings(file.path(), 0, "Malicious Extension", "Critical"));
                }
            }
        }

        catch (const std::exception &error)
        {
            std::cerr << "Error: " << error.what() << std::endl;
        }

        catch (...)
        {
            std::cerr << "Unknown Exception." << std::endl;
        }
    }

    else
    {
        std::cerr << "No argument was given, you need to execute the program with the path you want to explore! " << std::endl;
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
    }

    return 0;
}
