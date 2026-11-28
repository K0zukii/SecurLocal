cmake_minimum_required(VERSION 3.16)
project(SecurLocal LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)

FetchContent_Declare(
    json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
)
FetchContent_MakeAvailable(json)

option(ENABLE_MSVC_ANALYZE "Activate MSVC static analysis" OFF)

add_executable(SecurLocal 
    src/SecurLocal.cpp
)

target_include_directories(SecurLocal PRIVATE include)
target_link_libraries(SecurLocal PRIVATE nlohmann_json::nlohmann_json)

if (MSVC)
    target_compile_options(SecurLocal PRIVATE /W4 /permissive-)
    target_link_options(${PROJECT_NAME} PRIVATE "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
    
    if(ENABLE_MSVC_ANALYZE)
        target_compile_options(SecurLocal PRIVATE /analyze:only /analyze:log-)
    endif()
else()
    target_compile_options(SecurLocal PRIVATE -Wall -Wextra -Wpedantic)
endif()
