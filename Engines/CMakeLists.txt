cmake_minimum_required(VERSION 3.16)
include(FetchContent)
project(HermesKit VERSION 0.0.1 DESCRIPTION "A modular Red Team framework engineered for advanced evasion" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_FLAGS_RELEASE ${CMAKE_CXX_FLAGS_RELEASE} "-O2")

set(PROJECT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
# set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_ROOT}/bin")
# set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_ROOT}/lib")
# set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_ROOT}/lib")

#fetch dependency
find_package(LIEF REQUIRED)

add_library(includes INTERFACE)
#link include directories
target_include_directories(includes INTERFACE "${PROJECT_ROOT}/include" "${PROJECT_ROOT}/src")

file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS "${PROJECT_ROOT}/src/*.cpp")
add_library(HermesKit SHARED ${SOURCES})
target_link_libraries(HermesKit PRIVATE includes LIEF::LIEF)

add_subdirectory(src)
