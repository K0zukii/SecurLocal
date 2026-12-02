#include <iostream>
#include <fstream>
#include <filesystem>
#include <string>
#include <array>
#include <vector>

struct Findings
{
    std::filesystem::path filePath;
    std::size_t lineNumber{};
    std::string detectionType{};
    std::string severity{};
};

int main(int argc, char *argv[])
{
    std::vector<Findings>();
    std::array<std::string, 5> wordLists = {"password", "api_key", "secret", "token", "private_key"};

    bool findMdp{};
    if (argc == 2)
    {
        std::cout << "on est bien rentre dans le if pour commence la recherche! " << std::endl;
        try
        {
            for (const auto &file : std::filesystem::recursive_directory_iterator(argv[1], std::filesystem::directory_options::skip_permission_denied))
            {
                if (file.is_regular_file() && file.path().extension() == ".txt")
                {
                    std::ifstream fichier(file.path());

                    if (!fichier.is_open())
                    {
                        std::cerr << "Error, could not open the file." << std::endl;
                        continue;
                    }

                    std::string line{};
                    while (std::getline(fichier, line))
                    {
                        for (std::string_view words : wordLists)
                        {
                            if (line.find(words) != std::string::npos)
                            {
                                findMdp = true;

                                std::cout << line << std::endl;
                            }
                        }
                    }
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

    if (!findMdp)
    {
        std::cout << "No mdp was found!\n";
    }
    return 0;
}
