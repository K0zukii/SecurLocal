#include <iostream>
#include <fstream>
#include <filesystem>
#include <string>

int main()
{
    bool findMdp{};
    try
    {
        for (const auto &file : std::filesystem::recursive_directory_iterator("C:\\", std::filesystem::directory_options::skip_permission_denied))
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
                    if (line.find("mdp1:") != std::string::npos)
                    {
                        findMdp = true;

                        std::cout << line << std::endl;
                    }
                }

                fichier.close();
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

    if (!findMdp)
    {
        std::cout << "No mdp was found!\n";
    }
    return 0;
}
