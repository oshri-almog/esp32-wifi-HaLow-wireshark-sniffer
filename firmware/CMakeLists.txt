# The following lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.16)

if(NOT DEFINED ENV{MMIOT_ROOT})
    message(FATAL_ERROR "MMIOT_ROOT environment variable not defined. Please set it to the top-level MM-IoT-SDK directory (mm-iot-esp32, the one that contains framework/)")
endif()

message(STATUS "MMIOT_ROOT: $ENV{MMIOT_ROOT}")

if(DEFINED COUNTRY_CODE)
    message (Using country code: ${COUNTRY_CODE})
    add_compile_definitions(COUNTRY_CODE="${COUNTRY_CODE}")
endif()

# Restrict the build to main's dependency closure. This ESP-IDF has arduino-esp32
# installed as a core component, which otherwise force-pulls its whole tree
# (rainmaker/zigbee/esp-sr/protocomm) into every build and breaks on unrelated codegen.
set(COMPONENTS main)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(scan)
