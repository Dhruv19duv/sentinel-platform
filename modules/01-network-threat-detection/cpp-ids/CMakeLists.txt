cmake_minimum_required(VERSION 3.20)
project(sentinel-ids VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Source files
file(GLOB_RECURSE SOURCES src/*.cpp)

# Executable
add_executable(sentinel-ids ${SOURCES})

# Install
install(TARGETS sentinel-ids RUNTIME DESTINATION bin)
