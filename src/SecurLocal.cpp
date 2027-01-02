#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

using json = nlohmann::json;

namespace fs = std::filesystem;

// Settings:

int maxFindingsPerFile = 5;
std::uintmax_t maxSizePerFile = 30000000;
std::vector<std::string> excludeFolders{};

struct Findings
{
	fs::path filePath;
	std::size_t lineNumber{};
	std::string detectionType{};
	std::string severity{};
};

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Findings, filePath, lineNumber, detectionType, severity)

template <typename T, typename Pred>
void TryRead(const json &obj, std::string_view key, T &target, Pred valid)
{
	auto it = obj.find(key);
	if (it == obj.end())
		return;

	try
	{
		T value = it->get<T>();
		if (valid(value))
			target = std::move(value);
		else
			std::cerr << "Invalid value for '" << key << "', keeping default.\n";
	}
	catch (const json::exception &)
	{
		std::cerr << "Wrong type for '" << key << "', keeping default.\n";
	}
}

void LoadConfig()
{
	std::ifstream config("config.json");
	if (!config.is_open())
	{
		std::cerr << "Couldn't open config.json!\n";
		return;
	}

	try
	{
		json data = json::parse(config);
		const json *root = &data;
		if (data.is_array() && !data.empty() && data[0].is_object())
		{
			root = &data[0];
		}
		TryRead<int>(*root, "maxFindingPerFile", maxFindingsPerFile, [](int v)
					 { return v > 0; });
		TryRead<std::uintmax_t>(*root, "maxSizePerFile", maxSizePerFile, [](auto v)
								{ return v > 0; });
		TryRead<std::vector<std::string>>(*root, "exclude_folder", excludeFolders, [](const auto &)
										  { return true; });

		for (auto &ele : excludeFolders)
		{
			std::transform(ele.begin(), ele.end(), ele.begin(),
						   [](unsigned char ch)
						   {
							   return static_cast<char>(std::tolower(ch));
						   });
		}
	}
	catch (const json::parse_error &error)
	{
		std::cerr << "Couldn't parse config.json. " << '\n'
				  << "Error : " << error.what() << '\n'
				  << "Exception id: " << error.id << '\n';
	}
}

bool CreateJsonFile(const fs::path &path, const std::vector<Findings> &findingVector)
{
	std::error_code ec;
	if (!fs::exists(path, ec))
	{
		if (!fs::create_directory(path, ec))
		{
			std::cerr << "The destination folder doesn't exist, and trying to create one here failed ("
					  << ec.message()
					  << "). Please create the folder yourself, or specify a path that does exist.\n";
			return false;
		}
	}

	fs::path filePath = fs::path(path) / "result.json";
	std::ofstream file(filePath);
	if (!file)
	{
		std::cerr << "Couldn't create the file.\n";
		return false;
	}
	std::cout << "File created at " << filePath << '\n';
	json j = findingVector;
	file << j;
	return true;
}

int main(int argc, char *argv[])
{
	LoadConfig();
	std::cout << maxFindingsPerFile << '\n';
	std::cout << maxSizePerFile << '\n';

	std::vector<Findings> findingVector;
	std::array<std::string_view, 10> wordArray = {"password=", "api_key=", "secret=", "token=", "private_key=", "password:", "api_key:", "secret:", "token:", "private_key:"};
	std::array<std::string_view, 14> extensionArrays = {".txt", ".env", ".ini", ".conf", ".json", ".yml", ".log", ".md", ".yaml", ".toml", ".xml", ".sh", ".py", ".ps1"};
	std::array<std::string_view, 4> badExtensionArrays = {".pdf.exe", ".docx.exe", ".jpg.exe", ".png.exe"};

	if (argc == 3)
	{
		if (!fs::exists(argv[1]))
		{
			std::cerr << "The path specified doesnt exists.\n";
			return 1;
		}
		else if (!fs::is_directory(argv[1]))
		{
			std::cerr << "The path specified point to a file, you need to specify a path to a folder!\n";
			return 1;
		}

		try
		{
			for (auto it = fs::recursive_directory_iterator(argv[1], fs::directory_options::skip_permission_denied),
					  end = fs::recursive_directory_iterator();
				 it != end; ++it)
			{
				if (it->is_directory())
				{
					auto u8FolderName = it->path().filename().u8string();
					std::string folderName(u8FolderName.begin(), u8FolderName.end());

					std::transform(folderName.begin(), folderName.end(), folderName.begin(), [](unsigned char c)
								   { return static_cast<char>(std::tolower(c)); });

					if (std::any_of(excludeFolders.begin(), excludeFolders.end(), [&folderName](std::string_view e)
									{ return e == folderName; }))
					{
						it.disable_recursion_pending();
						continue;
					}
				}
				const auto &file = *it;

				if (!file.is_regular_file())
					continue;

				auto size = fs::file_size(file);
				if (size > maxSizePerFile)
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

				if (std::any_of(extensionArrays.begin(), extensionArrays.end(), [&ext, &name](std::string_view e)
								{ return e == ext || e == name; }))
				{
					std::ifstream fichier(file.path());

					if (!fichier.is_open())
					{
						std::cerr << "Error, could not open the file.\n";
						continue;
					}

					std::string line{};
					std::size_t lineCount{};
					int fileFindings{};
					while (std::getline(fichier, line))
					{
						if (fileFindings >= maxFindingsPerFile)
							break;
						line.erase(std::remove(line.begin(), line.end(), ' '), line.end());
						line.erase(std::remove(line.begin(), line.end(), '"'), line.end());
						lineCount++;
						std::transform(line.begin(), line.end(), line.begin(), [](unsigned char cha)
									   { return static_cast<char>(std::tolower(cha)); });

						for (std::string_view words : wordArray)
						{
							if (line.find(words) != std::string::npos)
							{
								findingVector.push_back(Findings(file.path(), lineCount, "Vulnerable Password", "High"));
								fileFindings++;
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
		std::cerr << "No argument/more than 3 arguments were given, you need to execute the program with the path you want to explore! \n";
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

		if (!CreateJsonFile(argv[2], findingVector))
		{
			return 1;
		}
	}

	else
	{
		std::cout << "Nothing was found during the scan!" << std::endl;
		return 0;
	}

	return 0;
}
